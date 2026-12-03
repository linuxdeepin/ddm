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

#ifndef DDM_DISPLAY_H
#define DDM_DISPLAY_H

#include <QObject>
#include <QPointer>
#include <QDir>
#include <QHash>
#include <QSet>

#include "Session.h"

class QLocalSocket;

namespace DDM {
    class Auth;
    class XorgDisplayServer;
    class TreelandDisplayServer;
    class SeatManager;
    class SocketServer;

    /** Class represents a display (seat) */
    class Display : public QObject {
        Q_OBJECT
        Q_DISABLE_COPY(Display)
    public:
        enum DisplayServerType {
            X11,
            Wayland,
            Treeland
        };
        Q_ENUM(DisplayServerType)

        /**
         * Constructor
         *
         * @param parent The SeatManager
         * @param name Seat name
         */
        explicit Display(SeatManager *parent, QString name);

        ~Display();

        /**
         * Tell Treeland to activate a certain session.
         *
         * Called with user = "dde" and an empty xdgSessionId
         * will send Treeland into lockscreen. Note: treeland internally
         * represents the dde greeter sentinel with id "0" (see treeland
         * src/seat/helper.cpp); ddm uses an empty string for the same
         * sentinel. The asymmetry is safe because treeland resolves the
         * dde session by username, not by this id.
         *
         * @param user Username
         * @param xdgSessionId Logind session ID
         */
        void activateSession(const QString &user, const QString &xdgSessionId);

        /** Seat name */
        QString name{};

        /** VT number of the greeter */
        int terminalId{ 0 };

        /** List of active authentications */
        QList<Auth *> auths;

    public slots:
        /**
         * Start the display.
         * This will start Treeland and show greeter.
         *
         * @return true on success, false on failure
         */
        bool start();

        /**
         * Stop the display.
         * Will be called automatically when destructed.
         */
        void stop();

        ///////////////////////////////////////////////////
        // Slots for socket to communicate with Treeland //
        ///////////////////////////////////////////////////

        void connected(QLocalSocket *socket);
        void login(QLocalSocket *socket,
                   const QString &user,
                   const QString &password,
                   const Session &session);
        void logout(QLocalSocket *socket, const QString &id);
        void lock(QLocalSocket *socket, const QString &id);
        void unlock(QLocalSocket *socket, const QString &user, const QString &password);

    signals:
        /** Emitted when stop() */
        void stopped();

        /////////////////////////////////////////////////////
        // Signals for socket to communicate with Treeland //
        /////////////////////////////////////////////////////
        
        void loginFailed(QLocalSocket *socket, const QString &user);

    private:
        /** Validate the desktop and reserve its seat/VT before authentication. */
        bool prepareUserSession(Auth *auth, const Session &session);

        /** Schedule authentication and launch; success is reported only after Start. */
        bool beginLogin(QLocalSocket *socket, Auth *auth, const Session &session,
                        const QByteArray &secret);

        /** Prepare the authenticated desktop environment and schedule its launch. */
        bool startUserSession(Auth *auth, const Session &session);

        /** Schedule the configured automatic login on the first greeter connection. */
        bool startAutologin(QLocalSocket *socket);

        void failLogin(Auth *auth, QLocalSocket *socket);
        void removeAuth(Auth *auth);
        void registerSession(Auth *auth, bool activate);
        void cancelUnlock(Auth *target);
        void detachManagedAuth(Auth *auth);
        void reconcileManagedSessions();

        /**
         * Remember the user and optionally the session of a successful
         * login. ddm owns this state and hands it to the greeter.
         */
        void recordLastLogin(const QString &user, const Session *session = nullptr);

        /** Indicates whether the display is started */
        bool m_started{ false };

        /** Indicates whether the greeter connected at least once (since start) */
        bool m_connectedOnce{ false };

        /** Treeland display server */
        TreelandDisplayServer *m_treeland{ nullptr };

        /** X11 display server, if started */
        XorgDisplayServer *m_x11Server{ nullptr };

        /** Socket server for communication with Treeland */
        SocketServer *m_socketServer { nullptr };

        /** Pending attempts stay distinct from successfully registered sessions. */
        QSet<Auth *> m_pendingLogins;
        QSet<Auth *> m_startingAuths;
        QSet<Auth *> m_registeredAuths;
        QHash<Auth *, int> m_groupVts;
        QHash<Auth *, Auth *> m_unlocks;
        bool m_stopping{ false };
    };
}

#endif // DDM_DISPLAY_H
