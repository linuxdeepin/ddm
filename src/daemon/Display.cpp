/***************************************************************************
 * Copyright (C) 2025-2026 UnionTech Software Technology Co., Ltd.
 * Copyright (c) 2014-2015 Pier Luigi Fiorini <pierluigi.fiorini@gmail.com>
 * Copyright (c) 2014 Martin Bříza <mbriza@redhat.com>
 * Copyright (c) 2013 Abdurrahman AVCI <abdurrahmanavci@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the
 * Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 ***************************************************************************/

#include "Display.h"

#include "Auth.h"
#include "Configuration.h"
#include "DaemonApp.h"
#include "DdeSeatdControl.h"
#include "DisplayManager.h"
#include "Messages.h"
#include "SeatManager.h"
#include "SocketServer.h"
#include "SocketWriter.h"
#include "TreelandConnector.h"
#include "TreelandDisplayServer.h"
#include "XorgDisplayServer.h"

#include "config.h"
#include "Login1Manager.h"

#include <QDBusConnection>
#include <QDebug>
#include <QFile>
#include <QLocalSocket>
#include <QScopeGuard>
#include <QThread>

#include <pwd.h>
#include <qstringliteral.h>
#include <systemd/sd-login.h>
#include <sys/time.h>
#include <unistd.h>
#include <linux/vt.h>
#include <utility>

#define STRINGIFY(x) #x

namespace DDM {
    static bool isTtyInUse(const QString &desiredTty) {
        char **sessions = nullptr;
        auto guard = qScopeGuard([&sessions] {
            if (sessions) {
                for (char **s = sessions; s && *s; ++s)
                    free(*s);
                free(sessions);
            }
        });
        sd_get_sessions(&sessions);
        for (char **s = sessions; s && *s; ++s) {
            char *tty = nullptr;
            char *state = nullptr;
            auto guard2 = qScopeGuard([&tty, &state] {
                if (tty)
                    free(tty);
                if (state)
                    free(state);
            });
            if (sd_session_get_tty(*s, &tty) < 0 || sd_session_get_state(*s, &state) < 0)
                continue;
            if (desiredTty == tty && strcmp(state, "closing") != 0) {
                qDebug() << "tty" << desiredTty << "already in use by session" << *s;
                return true;
            }
        }
        return false;
    }

    static int fetchAvailableVt() {
        if (!isTtyInUse(QStringLiteral("tty" STRINGIFY(DDM_INITIAL_VT)))) {
            return DDM_INITIAL_VT;
        }
        const auto vt = daemonApp->seatdControl()->activeVt();
        if (vt > 0 && !isTtyInUse(QStringLiteral("tty%1").arg(vt))) {
            return vt;
        }
        return daemonApp->seatdControl()->findAvailableVt();
    }

    static bool isVtReservedByDdm(int vt) {
        for (Display *display : std::as_const(daemonApp->seatManager()->displays)) {
            if (display->terminalId == vt)
                return true;
            for (Auth *auth : std::as_const(display->auths)) {
                if (auth->tty == vt)
                    return true;
            }
        }
        return false;
    }

    static int fetchAvailableUserVt() {
        for (int vt = DDM_INITIAL_VT; vt <= MAX_NR_CONSOLES; ++vt) {
            if (isVtReservedByDdm(vt))
                continue;
            if (!isTtyInUse(QStringLiteral("tty%1").arg(vt)))
                return vt;
        }

        return daemonApp->seatdControl()->findAvailableVt();
    }

    Display::Display(SeatManager *parent, QString name)
        : QObject(parent)
        , name(name)
        , m_socketServer(new SocketServer(this)) {

        // Create display server
        terminalId = fetchAvailableVt();
        qDebug("Using VT %d", terminalId);
        m_treeland = new TreelandDisplayServer(m_socketServer, this);

        // Record current VT as ddm user session
        DaemonApp::instance()->displayManager()->AddSession(
            {},
            name,
            "dde",
            terminalId);

        // connect connected signal
        connect(m_socketServer, &SocketServer::connected, this, &Display::connected);

        // connect login signal
        connect(m_socketServer, &SocketServer::login, this, &Display::login);

        // connect logout signal
        connect(m_socketServer, &SocketServer::logout, this, &Display::logout);

        // connect lock signal
        connect(m_socketServer, &SocketServer::lock, this, &Display::lock);

        // connect unlock signal
        connect(m_socketServer, &SocketServer::unlock,this, &Display::unlock);

        // connect login result signals
        connect(this, &Display::loginFailed, m_socketServer, &SocketServer::loginFailed);
    }

    Display::~Display() {
        stop();
    }

    void Display::activateSession(const QString &user, const QString &xdgSessionId) {
        qWarning() << "Display activateSession requested for user" << user
                   << "xdgSessionId" << xdgSessionId
                   << "display VT" << terminalId;
        if (xdgSessionId.isEmpty() && user != QStringLiteral("dde")) {
            qCritical() << "Invalid xdg session id" << xdgSessionId << "for user" << user;
            return;
        }

        m_treeland->activateUser(user, xdgSessionId);

        if (!xdgSessionId.isEmpty() && Logind::isAvailable()) {
            OrgFreedesktopLogin1ManagerInterface manager(Logind::serviceName(), Logind::managerPath(), QDBusConnection::systemBus());
            manager.ActivateSession(xdgSessionId);
        }
    }

    bool Display::start() {
        if (m_started)
            return true;
        if (m_stopping)
            return false;

        if (!daemonApp->seatdControl()->requestSwitchVt(terminalId)) {
            qCritical() << "Failed to switch to greeter VT" << terminalId;
            return false;
        }
        if (!m_treeland->start())
            return false;

        // start socket server
        m_socketServer->start("treeland");

        // Update dbus info
        DaemonApp::instance()->displayManager()->setAuthInfo(m_socketServer->socketAddress());

        // change the owner and group of the socket to avoid permission denied errors
        struct passwd *pw = getpwnam("dde");
        if (pw && chown(qPrintable(m_socketServer->socketAddress()), pw->pw_uid, pw->pw_gid) == -1)
            qWarning() << "Failed to change owner of the socket";

        // set flags
        m_started = true;
        reconcileManagedSessions();

        return true;
    }

    namespace {
        struct DetachedManagedSession {
            QPointer<Auth> auth;
            int vt{ 0 };
            QMetaObject::Connection started;
            QMetaObject::Connection failed;
            QMetaObject::Connection finished;
        };

        // Display shutdown detaches DA, but DDM still observes terminal
        // signals and owns the grouped VT until another Display takes over.
        QHash<QString, DetachedManagedSession> detachedManagedSessions;
    }

    void Display::stop() {
        if (m_stopping)
            return;
        const bool wasStarted = m_started;
        m_stopping = true;
        m_started = false;
        const QPointer<Display> display(this);

        while (!m_unlocks.isEmpty())
            cancelUnlock(m_unlocks.constBegin().key());
        while (!auths.isEmpty()) {
            Auth *auth = auths.constLast();
            if (auth->type == Treeland
                && (auth->sessionOpened || m_startingAuths.contains(auth))) {
                detachManagedAuth(auth);
            } else {
                removeAuth(auth);
            }
            if (!display)
                return;
        }

        if (wasStarted) {
            m_socketServer->stop();
            if (!display)
                return;
            if (m_x11Server)
                m_x11Server->stop();
            if (!display)
                return;
            m_treeland->stop();
            if (!display)
                return;
        }
        m_stopping = false;
        if (wasStarted)
            emit stopped();
    }

    void Display::connected(QLocalSocket *socket) {
        const QPointer<Display> display(this);
        const QPointer<QLocalSocket> connection(socket);
        reconcileManagedSessions();
        if (!display || !connection || socket->state() != QLocalSocket::ConnectedState)
            return;
        bool hasActiveUser = false;
        for (Auth *auth : std::as_const(auths)) {
            if (auth->sessionOpened && m_registeredAuths.contains(auth)) {
                hasActiveUser = true;
                SocketWriter(socket) << quint32(DaemonMessages::UserLoggedIn)
                                     << auth->user << auth->xdgSessionId;
            }
        }

        // Autologin is only tried on the first connection after boot.
        if (!m_connectedOnce) {
            m_connectedOnce = true;
            if (!hasActiveUser && !mainConfig()->autologinUser().isEmpty()) {
                if (startAutologin(socket))
                    return;
            }
            if (!display || !connection || socket->state() != QLocalSocket::ConnectedState)
                return;
        }

        SocketWriter(socket) << quint32(DaemonMessages::ShowGreeter);
    }

    void Display::recordLastLogin(const QString &user, const Session *session) {
        mainConfig()->setLastUser(user);
        if (session)
            mainConfig()->setLastSession(session->fileName());
    }

    void Display::login(QLocalSocket *socket,
                        const QString &user, const QString &password,
                        const Session &session) {
        if (user == QLatin1String("dde")) {
            qWarning() << "Login attempt for user dde";
            emit loginFailed(socket, user);
            return;
        }

        qInfo() << "Start login for user" << user;

        if (!m_started || m_stopping || !socket
            || socket->state() != QLocalSocket::ConnectedState)
            return;

        for (Auth *auth : std::as_const(auths)) {
            if (auth->user != user)
                continue;
            if (auth->type == Treeland && m_registeredAuths.contains(auth)
                && auth->sessionOpened && !auth->xdgSessionId.isEmpty()) {
                // The lock screen reuses Login for an already running session.
                // Verify the credential and unlock instead of starting a second login.
                unlock(socket, user, password);
                return;
            }
            if (m_pendingLogins.contains(auth) || auth->isBusy()
                || auth->authenticated || auth->sessionOpened) {
                qWarning() << "Login already pending or active for user" << user;
                emit loginFailed(socket, user);
                return;
            }
        }

        beginLogin(socket, new Auth(this, user), session, password.toLocal8Bit());
    }

    bool Display::prepareUserSession(Auth *auth, const Session &session) {
        if (!session.isValid() || session.xdgSessionType().isEmpty() || session.exec().isEmpty()) {
            qCritical() << "Invalid desktop session" << session.fileName();
            return false;
        }

        auth->seat = name;
        auth->sessionId = QStringLiteral("Session%1").arg(daemonApp->newSessionId());
        if (session.isSingleMode()) {
            auth->type = Treeland;
            const int ownerPid = daemonApp->treelandConnector()->mainPid();
            auth->tty = daemonApp->seatdControl()->createGroupVt(ownerPid, auth->user, auth->sessionId);
            if (auth->tty > 0)
                m_groupVts.insert(auth, auth->tty);
        } else {
            auth->type = session.xdgSessionType() == QLatin1String("x11") ? X11 : Wayland;
            auth->tty = fetchAvailableUserVt();
        }
        if (auth->tty <= 0) {
            qCritical() << "Failed to allocate VT for user session";
            return false;
        }
        return true;
    }

    bool Display::beginLogin(QLocalSocket *socket, Auth *auth, const Session &session,
                             const QByteArray &secret) {
        const QPointer<Display> display(this);
        const QPointer<Auth> attempt(auth);
        const QPointer<QLocalSocket> connection(socket);
        const QSharedPointer<const Session> loginSession = QSharedPointer<const Session>::create(session);
        auths.append(auth);
        m_pendingLogins.insert(auth);
        if (!prepareUserSession(auth, session)) {
            failLogin(auth, socket);
            return false;
        }

        connect(auth, &Auth::informationMessage, this, [connection](const QString &message) {
            if (connection && connection->state() == QLocalSocket::ConnectedState)
                SocketWriter(connection.data()) << quint32(DaemonMessages::InformationMessage) << message;
        });
        connect(auth, &Auth::authenticationFinished, this,
                [this, display, attempt, connection, loginSession](bool success) {
            if (!attempt || !m_pendingLogins.contains(attempt.data()))
                return;
            if (!success || !connection || connection->state() != QLocalSocket::ConnectedState) {
                failLogin(attempt.data(), connection.data());
                return;
            }
            const bool scheduled = startUserSession(attempt.data(), *loginSession);
            if (display && attempt && !scheduled)
                failLogin(attempt.data(), connection.data());
        });
        connect(auth, &Auth::sessionStartFailed, this, [this, attempt, connection]() {
            if (attempt && m_pendingLogins.contains(attempt.data()))
                failLogin(attempt.data(), connection.data());
        });
        connect(auth, &Auth::sessionStarted, this, [this, display, attempt, connection, loginSession]() {
            if (!attempt || !m_pendingLogins.remove(attempt.data()))
                return;
            m_startingAuths.remove(attempt.data());
            if (attempt->type == Treeland
                && (!connection || connection->state() != QLocalSocket::ConnectedState)) {
                // Cancel cannot stop an accepted Start. An abandoned pending
                // login must Stop explicitly, retaining its VT until Finished.
                attempt->closeSession();
                return;
            }
            registerSession(attempt.data(), true);
            if (display && attempt && m_registeredAuths.contains(attempt.data()))
                recordLastLogin(attempt->user, loginSession.data());
        });
        connect(auth, &Auth::sessionFinished, this, [this, attempt, connection]() {
            if (!attempt || !auths.contains(attempt.data()))
                return;
            if (m_pendingLogins.contains(attempt.data()))
                failLogin(attempt.data(), connection.data());
            else
                removeAuth(attempt.data());
        });
        const auto socketLost = [display, attempt]() {
            if (display && attempt && display->m_pendingLogins.contains(attempt.data())
                && (attempt->type == Treeland || !attempt->authenticated)
                && !display->m_startingAuths.contains(attempt.data())
                && !attempt->sessionOpened)
                display->removeAuth(attempt.data());
        };
        connect(socket, &QLocalSocket::disconnected, auth, socketLost);
        connect(socket, &QObject::destroyed, auth, socketLost);
        auth->authenticateAsync(secret);
        // The asynchronous contract reports authentication/start failure via
        // callbacks; scheduling is enough to keep connected() out of greeter.
        return true;
    }

    void Display::failLogin(Auth *auth, QLocalSocket *socket) {
        const QString user = auth->user;
        const QPointer<Display> display(this);
        const QPointer<QLocalSocket> connection(socket);
        removeAuth(auth);
        if (!display || !connection || connection->state() != QLocalSocket::ConnectedState)
            return;
        SocketWriter(connection.data()) << quint32(DaemonMessages::ShowGreeter);
        emit loginFailed(connection.data(), user);
    }

    void Display::cancelUnlock(Auth *target) {
        Auth *verification = m_unlocks.take(target);
        if (!verification)
            return;
        disconnect(verification, nullptr, this, nullptr);
        verification->deleteLater();
    }

    void Display::detachManagedAuth(Auth *auth) {
        const QString path = auth->managedSessionPath();
        const QString seat = auth->seat;
        const QString sessionId = auth->sessionId;
        const bool registered = m_registeredAuths.remove(auth);
        auths.removeAll(auth);
        m_pendingLogins.remove(auth);
        m_startingAuths.remove(auth);
        cancelUnlock(auth);
        disconnect(auth, nullptr, this, nullptr);
        auth->setParent(daemonApp);
        const QPointer<Auth> attempt(auth);
        DetachedManagedSession detached;
        detached.auth = auth;
        detached.vt = m_groupVts.take(auth);
        const auto finished = [path, attempt]() {
            auto entry = detachedManagedSessions.find(path);
            if (entry == detachedManagedSessions.end() || entry->auth != attempt)
                return;
            const int vt = entry->vt;
            detachedManagedSessions.erase(entry);
            if (vt > 0)
                daemonApp->seatdControl()->destroyGroupVt(vt);
            if (attempt)
                attempt->deleteLater();
        };
        detached.failed = connect(auth, &Auth::sessionStartFailed, auth, finished);
        detached.finished = connect(auth, &Auth::sessionFinished, auth, finished);
        detached.started = connect(auth, &Auth::sessionStarted, auth, [seat]() {
            // A Start accepted during display shutdown can be recovered by a
            // restarted display without another login or grouped-VT request.
            for (Display *current : std::as_const(daemonApp->seatManager()->displays)) {
                if (current->name != seat)
                    continue;
                const QPointer<Display> display(current);
                QMetaObject::invokeMethod(current, [display]() {
                    if (display && display->m_started)
                        display->reconcileManagedSessions();
                }, Qt::QueuedConnection);
            }
        });
        detachedManagedSessions.insert(path, detached);
        if (registered)
            daemonApp->displayManager()->RemoveSession(sessionId);
    }

    void Display::removeAuth(Auth *auth) {
        if (!auths.removeOne(auth))
            return;
        const QString sessionId = auth->sessionId;
        const bool registered = m_registeredAuths.remove(auth);
        m_pendingLogins.remove(auth);
        m_startingAuths.remove(auth);
        cancelUnlock(auth);
        disconnect(auth, nullptr, this, nullptr);
        const int vt = m_groupVts.take(auth);
        if (vt > 0)
            daemonApp->seatdControl()->destroyGroupVt(vt);
        auth->deleteLater();
        if (registered)
            daemonApp->displayManager()->RemoveSession(sessionId);
    }

    void Display::registerSession(Auth *auth, bool activate) {
        if (m_registeredAuths.contains(auth))
            return;
        const QPointer<Display> display(this);
        const QPointer<Auth> session(auth);
        m_registeredAuths.insert(auth);
        auto *manager = daemonApp->displayManager();
        manager->AddSession(auth->sessionId, name, auth->user, auth->tty);
        if (!display || !session || !m_registeredAuths.contains(session.data()))
            return;
        manager->setLastSession(auth->sessionId);
        if (!display || !session || !m_registeredAuths.contains(session.data()))
            return;
        manager->setLastActivatedUser(auth->user);
        if (!display || !session || !m_registeredAuths.contains(session.data()))
            return;
        if (activate && auth->type == Treeland)
            activateSession(auth->user, auth->xdgSessionId);
    }

    void Display::reconcileManagedSessions() {
        if (m_stopping || !m_started)
            return;
        const QPointer<Display> display(this);
        const auto sessions = Auth::managedSessions(name);
        if (!display || !m_started)
            return;
        for (const ManagedSessionInfo &info : sessions) {
            bool duplicate = false;
            for (Auth *auth : std::as_const(auths)) {
                if (auth->managedSessionPath() == info.objectPath
                    || auth->xdgSessionId == info.logindSessionId || auth->tty == int(info.vt)
                    || (auth->user == info.user && !auth->sessionOpened)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate)
                continue;
            Auth *auth = nullptr;
            auto detached = detachedManagedSessions.find(info.objectPath);
            if (detached != detachedManagedSessions.end() && detached->auth) {
                // Let the pending Start completion populate the existing Auth
                // first; its queued recovery callback will revisit this seat.
                if (!detached->auth->sessionOpened)
                    continue;
                auth = detached->auth.data();
                disconnect(detached->started);
                disconnect(detached->failed);
                disconnect(detached->finished);
                m_groupVts.insert(auth, detached->vt);
                detachedManagedSessions.erase(detached);
                auth->setParent(this);
            } else {
                if (detached != detachedManagedSessions.end())
                    detachedManagedSessions.erase(detached);
                auth = new Auth(this, info.user);
                if (!auth->adoptManagedSession(info)) {
                    delete auth;
                    continue;
                }
                m_groupVts.insert(auth, auth->tty);
            }
            auths.append(auth);
            const QPointer<Auth> adopted(auth);
            connect(auth, &Auth::sessionFinished, this, [this, adopted]() {
                if (adopted)
                    removeAuth(adopted.data());
            });
            registerSession(auth, false);
            if (!display || !m_started)
                return;
        }
    }

    bool Display::startUserSession(Auth *auth, const Session &session) {
        QByteArray cookie;
        const QPointer<Display> display(this);
        const QPointer<Auth> attempt(auth);
        qInfo() << "Authentication succeeded for user" << auth->user << ", opening session"
                << session.fileName() << ", command:" << session.exec() << ", VT:" << auth->tty;

        // Prepare session environment
        QProcessEnvironment env;
        env.insert(session.additionalEnv());

        env.insert(QStringLiteral("XDG_SESSION_PATH"), daemonApp->displayManager()->sessionPath(auth->sessionId));

        env.insert(QStringLiteral("PATH"), mainConfig()->usersDefaultPath());
        env.insert(QStringLiteral("DESKTOP_SESSION"), session.desktopSession());
        if (!session.desktopNames().isEmpty())
            env.insert(QStringLiteral("XDG_CURRENT_DESKTOP"), session.desktopNames());
        env.insert(QStringLiteral("XDG_SESSION_CLASS"), QStringLiteral("user"));
        env.insert(QStringLiteral("XDG_SESSION_TYPE"), session.xdgSessionType());
        env.insert(QStringLiteral("XDG_VTNR"), QString::number(auth->tty));
        env.insert(QStringLiteral("XDG_SEAT"), name);
        env.insert(QStringLiteral("XDG_SEAT_PATH"), daemonApp->displayManager()->seatPath(name));
        env.insert(QStringLiteral("XDG_SESSION_DESKTOP"), session.desktopNames());

        if (session.isSingleMode()) {
            env.insert("DDE_CURRENT_COMPOSITOR", "TreeLand");
        } else if (session.xdgSessionType() == QLatin1String("x11")) {
            qInfo() << "Stopping Treeland";
            daemonApp->treelandConnector()->disconnect();
            m_treeland->stop();
            QThread::msleep(500); // give some time to treeland to stop properly

            // Start X server
            qInfo() << "Starting X11 display server";
            m_x11Server = new XorgDisplayServer(this);
            connect(m_x11Server, &XorgDisplayServer::stopped, this, &Display::stop);
            const bool started = m_x11Server->start(auth->tty);
            if (!display || !attempt || !m_pendingLogins.contains(attempt.data()))
                return true;
            if (!started) {
                qCritical() << "Failed to start X11 display server";
                delete m_x11Server;
                m_x11Server = nullptr;
                return false;
            }
            m_x11Server->setupDisplay();
            auth->display = m_x11Server->display;
            env.insert(QStringLiteral("DISPLAY"), m_x11Server->display);
            cookie = m_x11Server->cookie();
        } else {
            qInfo() << "Stopping Treeland";
            daemonApp->treelandConnector()->disconnect();
            m_treeland->stop();
            QThread::msleep(500); // give some time to treeland to stop properly
        }

        // Treeland uses DA; helper-backed displays use the same completion
        // signals without changing their display-server preparation.
        if (!display || !attempt || !m_pendingLogins.contains(attempt.data()))
            return true;
        if (auth->type == Treeland)
            m_startingAuths.insert(auth);
        auth->openSessionAsync(session.exec(), env, cookie);
        return true;
    }

    bool Display::startAutologin(QLocalSocket *socket) {
        const QString user = mainConfig()->autologinUser();
        if (user.isEmpty())
            return false;

        if (user == QLatin1String("dde")) {
            qWarning() << "Autologin user must not be the greeter user";
            return false;
        }

        qInfo() << "Starting automatic login for user" << user;

        QString sessionValue = mainConfig()->autologinSession();
        if (sessionValue.isEmpty()) {
            sessionValue = mainConfig()->lastSession();
            if (!sessionValue.isEmpty())
                qInfo() << "No autologin session configured, using the last session" << sessionValue;
        }
        if (sessionValue.isEmpty()) {
            qWarning() << "No session configured for autologin, keeping greeter";
            return false;
        }

        Session session;
        if (QDir::isAbsolutePath(sessionValue)) {
            session.setTo(sessionValue);
        } else {
            session.setTo(Session::WaylandSession, sessionValue);
            if (!session.isValid())
                session.setTo(Session::X11Session, sessionValue);
        }
        if (!session.isValid()) {
            qCritical() << "Failed to load autologin session" << sessionValue;
            return false;
        }

        for (Auth *auth : std::as_const(auths)) {
            if (auth->user == user
                && (m_pendingLogins.contains(auth) || auth->isBusy()
                    || auth->authenticated || auth->sessionOpened))
                return true;
        }

        Auth *auth = new Auth(this, user);
        auth->pamService = QStringLiteral("ddm-autologin");
        return beginLogin(socket, auth, session, QByteArray());
    }

    void Display::logout([[maybe_unused]] QLocalSocket *socket, const QString &id) {
        qDebug() << "Logout requested for session id" << id;
        for (Auth *auth : std::as_const(auths)) {
            if (auth->xdgSessionId == id && auth->type == Treeland) {
                auth->closeSession();
                return;
            }
        }
        // Do not kill the session leader process before
        // TerminateSession! Logind will only kill the session's
        // cgroup (session_stop_scope) when the session is not in
        // "stopping" state, killing the session leader beforehand
        // will put the session in "stopping" early.

        // https://github.com/systemd/systemd/blob/main/src/login/logind-session.c#L938
        OrgFreedesktopLogin1ManagerInterface manager(Logind::serviceName(),
                                                     Logind::managerPath(),
                                                     QDBusConnection::systemBus());
        manager.TerminateSession(id);
    }

    void Display::lock([[maybe_unused]] QLocalSocket *socket, const QString &id) {
        qDebug() << "Lock requested for session id" << id;

        OrgFreedesktopLogin1ManagerInterface manager(Logind::serviceName(),
                                                     Logind::managerPath(),
                                                     QDBusConnection::systemBus());
        manager.LockSession(id);
    }

    void Display::unlock(QLocalSocket *socket, const QString &user, const QString &password) {
        if (user == QLatin1String("dde")) {
            emit loginFailed(socket, user);
            return;
        }

        if (!m_started || m_stopping || !socket
            || socket->state() != QLocalSocket::ConnectedState)
            return;

        Auth *target = nullptr;
        for (Auth *auth : std::as_const(auths)) {
            if (auth->user == user && m_registeredAuths.contains(auth)
                && auth->sessionOpened && !auth->xdgSessionId.isEmpty()) {
                target = auth;
                break;
            }
        }
        if (!target) {
            qWarning() << "No active session found for user" << user;
            emit loginFailed(socket, user);
            return;
        }
        if (m_unlocks.contains(target))
            return;

        Auth *verification = new Auth(this, user);
        verification->type = target->type;
        verification->seat = target->seat;
        verification->tty = target->tty;
        m_unlocks.insert(target, verification);
        const QPointer<Display> display(this);
        const QPointer<Auth> session(target);
        const QPointer<Auth> attempt(verification);
        const QPointer<QLocalSocket> connection(socket);
        connect(verification, &Auth::informationMessage, this, [connection](const QString &message) {
            if (connection && connection->state() == QLocalSocket::ConnectedState)
                SocketWriter(connection.data()) << quint32(DaemonMessages::InformationMessage) << message;
        });
        connect(verification, &Auth::authenticationFinished, this,
                [this, display, session, attempt, connection, user](bool success) {
            if (!session || !attempt || m_unlocks.value(session.data()) != attempt.data())
                return;
            cancelUnlock(session.data());
            if (!connection || connection->state() != QLocalSocket::ConnectedState)
                return;
            if (!success || !auths.contains(session.data()) || !session->sessionOpened) {
                emit loginFailed(connection.data(), user);
                return;
            }
            OrgFreedesktopLogin1ManagerInterface manager(Logind::serviceName(),
                                                         Logind::managerPath(),
                                                         QDBusConnection::systemBus());
            manager.UnlockSession(session->xdgSessionId);
            if (session->type == Treeland)
                activateSession(user, session->xdgSessionId);
            else if (!daemonApp->seatdControl()->requestSwitchVt(session->tty))
                qWarning() << "Failed to switch to session VT" << session->tty << "for user" << user;
            if (!display || !session || !auths.contains(session.data()))
                return;
            daemonApp->displayManager()->setLastActivatedUser(user);
            if (display)
                recordLastLogin(user);
        });
        const auto cancel = [display, session, attempt]() {
            if (display && session && attempt
                && display->m_unlocks.value(session.data()) == attempt.data())
                display->cancelUnlock(session.data());
        };
        connect(socket, &QLocalSocket::disconnected, verification, cancel);
        connect(socket, &QObject::destroyed, verification, cancel);
        connect(target, &QObject::destroyed, verification, [display, target]() {
            if (display)
                display->cancelUnlock(target);
        });
        verification->authenticateAsync(password.toLocal8Bit());
    }
}
