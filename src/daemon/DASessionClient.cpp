// Copyright (C) 2026 UnionTech Software Technology Co., Ltd.
// SPDX-License-Identifier: GPL-2.0-or-later

#include "DASessionClient.h"

#include <QCoreApplication>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDBusPendingCallWatcher>
#include <QDBusReply>
#include <QDBusPendingReply>
#include <QDBusServiceWatcher>
#include <QElapsedTimer>
#include <QPointer>
#include <QRegularExpression>
#include <QTemporaryFile>
#include <QtEndian>
#include <fcntl.h>
#include <limits>
#include <unistd.h>

namespace DDM {
namespace {
const QString service = QStringLiteral("org.deepin.dde.Authenticate1.LoginManager");
const QString root = QStringLiteral("/org/deepin/dde/Authenticate1/LoginManager");
const QString sessionInterface = service + QStringLiteral(".Session");
constexpr int callTimeout = 15000;
constexpr int operationTimeout = 120000;

QDBusMessage message(const QString &path, const QString &method, const QVariantList &arguments = {})
{
    auto result = QDBusMessage::createMethodCall(service, path, path == root ? service : sessionInterface, method);
    result.setArguments(arguments);
    return result;
}

bool validText(const QString &text, int maximum, bool empty = true)
{
    return (empty || !text.isEmpty()) && !text.contains(QChar::Null)
            && text.toUtf8().size() <= maximum;
}

bool validSeat(const QString &seat)
{
    static const QRegularExpression expression(QStringLiteral("\\Aseat[A-Za-z0-9_-]{1,60}\\z"));
    return expression.match(seat).hasMatch();
}

// A regular anonymous file cannot block a PAM worker waiting for EOF, unlike a pipe.
QDBusUnixFileDescriptor credentialFD(const QByteArray &secret)
{
    if (secret.size() > 1024)
        return {};
    QTemporaryFile file;
    if (!file.open() || ::unlink(file.fileName().toLocal8Bit().constData()) != 0)
        return {};
    const quint32 length = qToLittleEndian(static_cast<quint32>(secret.size()));
    if (file.write(reinterpret_cast<const char *>(&length), sizeof(length)) != sizeof(length)
            || file.write(secret) != secret.size() || !file.flush() || !file.seek(0))
        return {};
    return QDBusUnixFileDescriptor(file.handle()); // Qt duplicates; file closes its original.
}

bool terminal(const QString &state)
{
    return state == QLatin1String("finished") || state == QLatin1String("failed")
            || state == QLatin1String("cancelled");
}
}

DASessionClient::DASessionClient(QObject *parent)
    : DASessionClient(QDBusConnection::systemBus(), parent)
{
}

DASessionClient::DASessionClient(const QDBusConnection &connection, QObject *parent)
    : QObject(parent), m_bus(connection),
      m_serviceWatcher(new QDBusServiceWatcher(service, m_bus, QDBusServiceWatcher::WatchForOwnerChange, this))
{
    qDBusRegisterMetaType<DAEnvironment>();
    qDBusRegisterMetaType<DANamespaces>();
    qDBusRegisterMetaType<QList<QDBusObjectPath>>();
    m_deadline.setSingleShot(true);
    connect(&m_deadline, &QTimer::timeout, this, [this] { fail(QStringLiteral("DA operation timed out")); });
    connect(m_serviceWatcher, &QDBusServiceWatcher::serviceOwnerChanged, this, &DASessionClient::ownerChanged);
}

DASessionClient::~DASessionClient()
{
    // DDM restart must leave DA-owned running sessions alive.
    if (m_phase == Phase::Starting) {
        // Destruction never Stops a session that may already have launched.
        if (!m_receiptPending && m_info.state != QLatin1String("running")
                && m_info.state != QLatin1String("stopping") && m_connected)
            m_bus.asyncCall(message(m_info.objectPath, QStringLiteral("Cancel")), callTimeout);
        ++m_generation;
    } else if (m_phase != Phase::Running && m_phase != Phase::Stopping && m_phase != Phase::Aborting) {
        cancel();
    }
    unbind();
    clearSecret();
}

bool DASessionClient::isBusy() const
{
    return m_phase == Phase::Creating || m_phase == Phase::Authenticating || m_phase == Phase::Starting;
}

QString DASessionClient::stableSessionId(const QString &path)
{
    static const QRegularExpression expression(
        QStringLiteral("\\A/org/deepin/dde/Authenticate1/LoginManager/Session_([0-9a-f]{32})\\z"));
    const auto match = expression.match(path);
    return match.hasMatch() ? QStringLiteral("Session") + match.captured(1) : QString();
}

QString DASessionClient::sessionId() const
{
    return stableSessionId(m_info.objectPath);
}

void DASessionClient::clearSecret()
{
    // Wipe the owned copy; never modify the greeter's QByteArray.
    if (!m_secret.isEmpty()) {
        volatile char *bytes = m_secret.data();
        for (qsizetype i = 0; i < m_secret.size(); ++i)
            bytes[i] = 0;
    }
    m_secret.clear();
}

void DASessionClient::call(const QString &method, const QVariantList &arguments,
                           std::function<void(const QDBusMessage &)> completion)
{
    const auto generation = m_generation;
    auto watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(message(m_info.objectPath, method, arguments), callTimeout), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this,
            [this, generation, completion = std::move(completion)](QDBusPendingCallWatcher *watcher) {
        const auto reply = watcher->reply();
        watcher->deleteLater();
        if (generation == m_generation)
            completion(reply);
    });
}

bool DASessionClient::bind()
{
    if (m_bound)
        return true;
    const auto &path = m_info.objectPath;
    bool ok = m_bus.connect(service, path, sessionInterface, QStringLiteral("Prompt"), this, SLOT(prompt(quint32,int,QString)));
    ok = m_bus.connect(service, path, sessionInterface, QStringLiteral("StateChanged"), this, SLOT(stateChanged(QString))) && ok;
    ok = m_bus.connect(service, path, sessionInterface, QStringLiteral("Started"), this, SLOT(started(QString,quint32))) && ok;
    ok = m_bus.connect(service, path, sessionInterface, QStringLiteral("Finished"), this, SLOT(finished(int,int))) && ok;
    ok = m_bus.connect(service, path, sessionInterface, QStringLiteral("Failed"), this, SLOT(failed(QString,int,QString))) && ok;
    m_bound = true; // Also clean partial subscriptions if binding failed.
    if (!ok)
        unbind();
    return ok;
}

void DASessionClient::unbind()
{
    if (!m_bound)
        return;
    m_bus.disconnect(service, m_info.objectPath, sessionInterface, QStringLiteral("Prompt"), this, SLOT(prompt(quint32,int,QString)));
    m_bus.disconnect(service, m_info.objectPath, sessionInterface, QStringLiteral("StateChanged"), this, SLOT(stateChanged(QString)));
    m_bus.disconnect(service, m_info.objectPath, sessionInterface, QStringLiteral("Started"), this, SLOT(started(QString,quint32)));
    m_bus.disconnect(service, m_info.objectPath, sessionInterface, QStringLiteral("Finished"), this, SLOT(finished(int,int)));
    m_bus.disconnect(service, m_info.objectPath, sessionInterface, QStringLiteral("Failed"), this, SLOT(failed(QString,int,QString)));
    m_bound = false;
}

void DASessionClient::authenticate(const QString &user, const QString &profile, const QString &seat,
                                   quint32 vt, const QByteArray &secret)
{
    if (m_phase != Phase::Idle)
        return;
    m_phase = Phase::Creating;
    m_info.user = user;
    m_info.seat = seat;
    m_info.vt = vt;
    m_profile = profile;
    if (!validText(user, 256, false) || !validSeat(seat) || vt == 0 || vt > 65535
            || (profile != QLatin1String("login") && profile != QLatin1String("autologin"))
            || secret.size() > 1024 || !m_bus.isConnected()
            || !(m_bus.connectionCapabilities() & QDBusConnection::UnixFileDescriptorPassing)) {
        fail(QStringLiteral("Invalid DA login context or unavailable bus"));
        return;
    }
    m_secret = QByteArray(secret.constData(), secret.size());
    m_deadline.start(operationTimeout);
    const auto generation = ++m_generation;
    QPointer<DASessionClient> self(this);
    const auto bus = m_bus;
    // Creation can outlive the Auth object: cancel the returned attempt even then.
    auto watcher = new QDBusPendingCallWatcher(m_bus.asyncCall(message(root, QStringLiteral("CreateLogin"),
        {user, profile, seat, vt}), callTimeout), QCoreApplication::instance());
    connect(watcher, &QDBusPendingCallWatcher::finished, watcher,
            [self, bus, generation](QDBusPendingCallWatcher *watcher) {
        QDBusPendingReply<QDBusObjectPath> reply = *watcher;
        watcher->deleteLater();
        if (!self || self->m_generation != generation) {
            if (!reply.isError() && !stableSessionId(reply.value().path()).isEmpty())
                bus.asyncCall(message(reply.value().path(), QStringLiteral("Cancel")), callTimeout);
            return;
        }
        if (reply.isError() || stableSessionId(reply.value().path()).isEmpty()) {
            self->fail(QStringLiteral("DA CreateLogin failed"));
            return;
        }
        self->m_info.objectPath = reply.value().path();
        if (!self->bind()) {
            self->fail(QStringLiteral("DA signal subscription failed"));
            return;
        }
        self->m_phase = Phase::Authenticating;
        self->call(QStringLiteral("Authenticate"), {}, [self](const QDBusMessage &reply) {
            if (self && reply.type() == QDBusMessage::ErrorMessage && self->m_phase == Phase::Authenticating)
                self->fail(QStringLiteral("DA Authenticate failed"));
        });
    });
}

void DASessionClient::prompt(quint32 id, int style, const QString &text)
{
    if (m_phase == Phase::Terminal || !m_connected)
        return;
    if (!validText(text, 65536) || style < 1 || style > 4) {
        fail(QStringLiteral("Invalid DA prompt"));
        return;
    }
    if (style >= 3) {
        if (id != 0) {
            fail(QStringLiteral("Invalid informational prompt"));
            return;
        }
        Q_EMIT informationMessage(text);
        return;
    }
    if ((m_phase != Phase::Authenticating && m_phase != Phase::Starting) || id == 0 || id <= m_lastPrompt) {
        fail(QStringLiteral("Out-of-order DA prompt"));
        return;
    }
    m_lastPrompt = id;
    const auto fd = credentialFD(style == 1 ? m_secret : m_info.user.toUtf8());
    if (!fd.isValid()) {
        fail(QStringLiteral("Cannot frame DA credential"));
        return;
    }
    call(QStringLiteral("Respond"), {id, QVariant::fromValue(fd)}, [this](const QDBusMessage &reply) {
        if (reply.type() == QDBusMessage::ErrorMessage && isBusy())
            fail(QStringLiteral("DA Respond failed"));
    });
}

void DASessionClient::stateChanged(const QString &state)
{
    if (!m_connected || m_phase == Phase::Terminal)
        return;
    if (m_phase == Phase::Aborting) {
        if (state == QLatin1String("running") || state == QLatin1String("stopping")) {
            m_info.state = state;
            requestAbort();
        }
        if (state == QLatin1String("cancelled"))
            finishAbort();
        return; // Finished/Failed carry the real terminal receipt; no timeout can invent it.
    }
    if (state == QLatin1String("failed")) {
        // Failed follows StateChanged on the same bus sender; preserve its PAM detail.
        QTimer::singleShot(0, this, [this] {
            if (m_phase != Phase::Terminal)
                fail(QStringLiteral("DA session failed"));
        });
        return;
    }
    if (state == QLatin1String("cancelled")) {
        fail(QStringLiteral("DA session cancelled"));
        return;
    }
    if (state == QLatin1String("finished")) {
        if (m_receiptPending)
            m_finishPending = true;
        else if (m_phase == Phase::Running || m_phase == Phase::Stopping)
            finish();
        else
            fail(QStringLiteral("DA finished before starting"));
        return;
    }
    static const QStringList states = {QStringLiteral("ready"), QStringLiteral("authenticating"),
        QStringLiteral("authenticated"), QStringLiteral("starting"), QStringLiteral("running"), QStringLiteral("stopping")};
    const int incoming = states.indexOf(state);
    const int current = m_phase == Phase::Authenticating ? 1 : m_phase == Phase::Authenticated ? 2
            : m_phase == Phase::Starting ? 3 : m_phase == Phase::Running ? 4 : m_phase == Phase::Stopping ? 5 : -1;
    if (incoming < 0 || current < 0) {
        fail(QStringLiteral("Invalid DA state"));
        return;
    }
    if (incoming <= current)
        return; // Delayed worker states may trail the local method reservation.
    if (incoming == 2 && m_phase == Phase::Authenticating) {
        m_phase = Phase::Authenticated;
        m_info.state = state;
        Q_EMIT authenticationFinished(true);
    } else if (incoming == 4 && m_phase == Phase::Starting) {
        m_info.state = state; // Started plus verified GetInfo is the completion receipt.
    } else if (incoming == 5 && (m_phase == Phase::Running
                               || (m_phase == Phase::Starting && m_info.state == QLatin1String("running")))) {
        if (m_phase == Phase::Running)
            m_phase = Phase::Stopping;
        m_info.state = state;
    } else {
        fail(QStringLiteral("Out-of-order DA state"));
    }
}

bool DASessionClient::reservedEnvironmentKey(const QString &key)
{
    static const QStringList reserved = {
        QStringLiteral("HOME"), QStringLiteral("USER"), QStringLiteral("LOGNAME"), QStringLiteral("SHELL"),
        QStringLiteral("PWD"), QStringLiteral("XDG_SESSION_ID"), QStringLiteral("XDG_RUNTIME_DIR"),
        QStringLiteral("DBUS_SESSION_BUS_ADDRESS"), QStringLiteral("DEEPIN_SESSION_USER_SHELL"),
        QStringLiteral("BASH_ENV"), QStringLiteral("ENV"), QStringLiteral("IFS"), QStringLiteral("SHELLOPTS"),
        QStringLiteral("BASHOPTS"), QStringLiteral("CDPATH"), QStringLiteral("GLOBIGNORE"),
        QStringLiteral("PYTHONPATH"), QStringLiteral("PYTHONHOME"), QStringLiteral("PYTHONSTARTUP"),
        QStringLiteral("PERL5LIB"), QStringLiteral("PERLLIB"), QStringLiteral("PERL5OPT"), QStringLiteral("RUBYLIB"),
        QStringLiteral("RUBYOPT"), QStringLiteral("NODE_OPTIONS"), QStringLiteral("NODE_PATH"),
        QStringLiteral("GCONV_PATH"), QStringLiteral("LOCPATH"), QStringLiteral("GLIBC_TUNABLES"),
        QStringLiteral("GETCONF_DIR"), QStringLiteral("NLSPATH"), QStringLiteral("JAVA_TOOL_OPTIONS"),
        QStringLiteral("_JAVA_OPTIONS"), QStringLiteral("JDK_JAVA_OPTIONS"), QStringLiteral("GIO_EXTRA_MODULES"),
        QStringLiteral("GTK_PATH"), QStringLiteral("QT_PLUGIN_PATH"), QStringLiteral("QT_QPA_PLATFORM_PLUGIN_PATH"),
        QStringLiteral("SYSTEMD_BUS_TIMEOUT"), QStringLiteral("SYSTEMD_LOG_TARGET")
    };
    return key.startsWith(QLatin1String("LD_")) || key.startsWith(QLatin1String("DYLD_")) || reserved.contains(key);
}

void DASessionClient::start(const QStringList &argv, const DAEnvironment &environment,
                            const QStringList &namespacePaths, const QString &logFile)
{
    if (m_phase != Phase::Authenticated)
        return;
    m_phase = Phase::Starting;
    if (argv.isEmpty() || !argv.first().startsWith(QLatin1Char('/')) || argv.first() == QLatin1String("/")
            || argv.size() > 128 || namespacePaths.size() > 16 || environment.size() > 128) {
        fail(QStringLiteral("Invalid DA start payload"));
        return;
    }
    for (const auto &arg : argv) {
        if (!validText(arg, 4096)) {
            fail(QStringLiteral("Invalid DA argument"));
            return;
        }
    }
    static const QRegularExpression envKey(QStringLiteral("\\A[A-Za-z_][A-Za-z0-9_]{0,255}\\z"));
    for (auto it = environment.cbegin(); it != environment.cend(); ++it) {
        if (!envKey.match(it.key()).hasMatch() || reservedEnvironmentKey(it.key()) || !validText(it.value(), 4096)) {
            fail(QStringLiteral("Invalid DA environment"));
            return;
        }
    }
    DANamespaces namespaces;
    namespaces.reserve(namespacePaths.size());
    for (const auto &path : namespacePaths) {
        if (!validText(path, 4095, false)) {
            fail(QStringLiteral("Invalid configured namespace path"));
            return;
        }
        const int fd = ::open(path.toLocal8Bit().constData(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            fail(QStringLiteral("Cannot open configured namespace"));
            return;
        }
        namespaces.append(QDBusUnixFileDescriptor(fd));
        ::close(fd);
    }
    m_startSubmitted = true;
    call(QStringLiteral("Start"), {argv, QVariant::fromValue(environment), QVariant::fromValue(namespaces), logFile},
         [this](const QDBusMessage &reply) {
        if (reply.type() == QDBusMessage::ErrorMessage && m_phase == Phase::Starting)
            fail(QStringLiteral("DA Start failed"));
    });
}

bool DASessionClient::decodeInfo(const QString &path, const QVariantMap &values, ManagedSessionInfo &info, bool runningOnly)
{
    const auto string = [&values](const char *key) { return values.value(QLatin1String(key)).metaType().id() == QMetaType::QString; };
    for (const char *key : {"User", "Profile", "Seat", "State", "LogindSessionID", "Error"}) {
        if (!string(key))
            return false;
    }
    if (values.value(QStringLiteral("VT")).metaType().id() != QMetaType::UInt
            || values.value(QStringLiteral("PID")).metaType().id() != QMetaType::UInt
            || values.value(QStringLiteral("ExitCode")).metaType().id() != QMetaType::Int
            || values.value(QStringLiteral("ExitSignal")).metaType().id() != QMetaType::Int)
        return false;
    info = {path, values.value(QStringLiteral("User")).toString(), values.value(QStringLiteral("Seat")).toString(),
            values.value(QStringLiteral("LogindSessionID")).toString(), values.value(QStringLiteral("State")).toString(),
            values.value(QStringLiteral("VT")).toUInt(), values.value(QStringLiteral("PID")).toUInt()};
    const auto profile = values.value(QStringLiteral("Profile")).toString();
    const int exitCode = values.value(QStringLiteral("ExitCode")).toInt();
    const int exitSignal = values.value(QStringLiteral("ExitSignal")).toInt();
    const bool running = info.state == QLatin1String("running") || info.state == QLatin1String("stopping");
    return !stableSessionId(path).isEmpty() && validText(info.user, 256, false) && validSeat(info.seat)
            && info.vt > 0 && info.vt <= 65535 && (profile == QLatin1String("login") || profile == QLatin1String("autologin"))
            && (running || (!runningOnly && terminal(info.state)))
            && validText(info.logindSessionId, 65536, !running) && (!running || info.pid > 0)
            && exitCode >= 0 && exitCode <= 255 && exitSignal >= 0 && exitSignal <= 64
            && validText(values.value(QStringLiteral("Error")).toString(), 65536);
}

bool DASessionClient::matches(const ManagedSessionInfo &info) const
{
    return info.objectPath == m_info.objectPath && info.user == m_info.user && info.seat == m_info.seat && info.vt == m_info.vt;
}

void DASessionClient::started(const QString &id, quint32 pid)
{
    if (!m_connected || m_phase == Phase::Terminal)
        return;
    if (m_phase == Phase::Aborting) {
        if (validText(id, 65536, false) && pid > 0 && m_info.logindSessionId.isEmpty()) {
            m_info.logindSessionId = id;
            m_info.pid = pid;
            m_info.state = QStringLiteral("running");
            requestAbort();
        }
        return;
    }
    if (m_phase != Phase::Starting || m_receiptPending || !validText(id, 65536, false) || pid == 0) {
        fail(QStringLiteral("Invalid DA Started receipt"));
        return;
    }
    m_receiptPending = true;
    m_info.logindSessionId = id;
    m_info.pid = pid;
    readReceipt(id, pid);
}

void DASessionClient::readReceipt(const QString &id, quint32 pid)
{
    call(QStringLiteral("GetInfo"), {}, [this, id, pid](const QDBusMessage &message) {
        QDBusPendingReply<QVariantMap> reply = QDBusPendingCall::fromCompletedCall(message);
        ManagedSessionInfo info;
        if (reply.isError() || !decodeInfo(m_info.objectPath, reply.value(), info, false) || !matches(info)
                || info.logindSessionId != id || info.pid != pid
                || reply.value().value(QStringLiteral("Profile")).toString() != m_profile) {
            fail(QStringLiteral("DA runtime metadata disagrees with Started"));
            return;
        }
        m_info = info;
        m_receiptPending = false;
        m_phase = info.state == QLatin1String("stopping") ? Phase::Stopping : Phase::Running;
        m_deadline.stop();
        clearSecret();
        const bool ended = m_finishPending || terminal(info.state);
        QPointer<DASessionClient> self(this);
        Q_EMIT sessionStarted();
        if (self && ended)
            finish();
    });
}

void DASessionClient::finished(int exitCode, int exitSignal)
{
    if (!m_connected || m_phase == Phase::Terminal)
        return;
    if (exitCode < 0 || exitCode > 255 || exitSignal < 0 || exitSignal > 64) {
        fail(QStringLiteral("Invalid DA exit status"));
        return;
    }
    m_terminalReceipt = true;
    if (m_phase == Phase::Aborting) {
        finishAbort();
        return;
    }
    if (m_receiptPending)
        m_finishPending = true;
    else if (m_phase == Phase::Running || m_phase == Phase::Stopping)
        finish();
    else
        fail(QStringLiteral("Out-of-order DA Finished"));
}

void DASessionClient::failed(const QString &phase, int code, const QString &text)
{
    Q_UNUSED(code)
    if (!m_connected || m_phase == Phase::Terminal)
        return;
    static const QStringList phases = {QStringLiteral("init"), QStringLiteral("authenticate"), QStringLiteral("account"),
        QStringLiteral("credentials"), QStringLiteral("open"), QStringLiteral("start"), QStringLiteral("cleanup"), QStringLiteral("protocol")};
    if ((m_phase == Phase::Starting || m_phase == Phase::Running || m_phase == Phase::Stopping)
            && phases.contains(phase) && validText(text, 65536))
        m_terminalReceipt = true;
    if (m_phase == Phase::Aborting) {
        if (phases.contains(phase) && validText(text, 65536))
            finishAbort();
        else
            Q_EMIT informationMessage(QStringLiteral("Invalid DA terminal failure"));
        return;
    }
    fail(phases.contains(phase) && validText(text, 65536) ? text : QStringLiteral("Invalid DA failure"));
}

void DASessionClient::fail(const QString &text)
{
    if (m_phase == Phase::Idle || m_phase == Phase::Terminal)
        return;
    if (m_phase == Phase::Aborting) {
        Q_EMIT informationMessage(text);
        return;
    }
    if (m_phase == Phase::Starting && m_startSubmitted) {
        abortStart(text);
        return;
    }
    if (m_phase == Phase::Running || m_phase == Phase::Stopping) {
        QPointer<DASessionClient> self(this);
        Q_EMIT informationMessage(text);
        // A transport/protocol error is not proof that PAM and the desktop
        // have stopped. Keep the registered session/VT until a real receipt.
        if (self && m_terminalReceipt)
            finish();
        return;
    }
    const auto previous = m_phase;
    cancel();
    QPointer<DASessionClient> self(this);
    Q_EMIT informationMessage(text);
    if (!self)
        return;
    if (previous == Phase::Creating || previous == Phase::Authenticating)
        Q_EMIT authenticationFinished(false);
    else if (previous == Phase::Starting || previous == Phase::Authenticated)
        Q_EMIT sessionStartFailed();
    else
        Q_EMIT sessionFinished();
}

void DASessionClient::abortStart(const QString &text)
{
    m_phase = Phase::Aborting;
    ++m_generation;
    m_receiptPending = false;
    m_finishPending = false;
    m_deadline.stop();
    clearSecret();
    if (!m_connected)
        unbind();
    QPointer<DASessionClient> self(this);
    Q_EMIT informationMessage(text);
    if (!self)
        return;
    if (m_terminalReceipt)
        finishAbort();
    else if (m_connected)
        requestAbort();
}

void DASessionClient::requestAbort()
{
    const bool stopping = !m_info.logindSessionId.isEmpty() || m_info.state == QLatin1String("running")
            || m_info.state == QLatin1String("stopping");
    if (stopping && m_stopRequested)
        return;
    if (stopping)
        m_stopRequested = true;
    call(stopping ? QStringLiteral("Stop") : QStringLiteral("Cancel"), {}, [this, stopping](const QDBusMessage &reply) {
        if (reply.type() != QDBusMessage::ErrorMessage || m_phase != Phase::Aborting)
            return;
        QPointer<DASessionClient> self(this);
        Q_EMIT informationMessage(QStringLiteral("DA cleanup transport failed; retaining session ownership until recovery"));
        // Cancel may race the accepted Start. GetInfo, not a guessed PID, proves whether Stop applies.
        if (self && !stopping && m_connected)
            reconnect();
    });
}

void DASessionClient::finishAbort()
{
    if (m_phase != Phase::Aborting)
        return;
    m_phase = Phase::Terminal;
    ++m_generation;
    m_deadline.stop();
    clearSecret();
    unbind();
    Q_EMIT sessionStartFailed();
}

void DASessionClient::cancel()
{
    if (m_phase == Phase::Idle || m_phase == Phase::Terminal)
        return;
    if (m_phase == Phase::Aborting)
        return;
    if (m_phase == Phase::Starting && m_startSubmitted) {
        abortStart(QStringLiteral("DA login cancelled after session launch"));
        return;
    }
    const bool running = m_phase == Phase::Running || m_phase == Phase::Stopping || m_receiptPending;
    ++m_generation;
    m_deadline.stop();
    clearSecret();
    if (!m_info.objectPath.isEmpty() && m_connected)
        m_bus.asyncCall(message(m_info.objectPath, running ? QStringLiteral("Stop") : QStringLiteral("Cancel")), callTimeout);
    m_phase = Phase::Terminal;
    unbind();
}

bool DASessionClient::stop()
{
    if (m_phase == Phase::Stopping)
        return true;
    if (m_phase != Phase::Running || !m_connected)
        return false;
    m_phase = Phase::Stopping;
    call(QStringLiteral("Stop"), {}, [this](const QDBusMessage &reply) {
        if (reply.type() == QDBusMessage::ErrorMessage && m_phase == Phase::Stopping) {
            m_phase = Phase::Running;
            Q_EMIT informationMessage(QStringLiteral("DA Stop failed"));
        }
    });
    return true;
}

void DASessionClient::finish()
{
    if (m_phase == Phase::Terminal)
        return;
    m_phase = Phase::Terminal;
    ++m_generation;
    m_deadline.stop();
    clearSecret();
    unbind();
    Q_EMIT sessionFinished();
}

void DASessionClient::ownerChanged(const QString &, const QString &oldOwner, const QString &newOwner)
{
    if (!oldOwner.isEmpty()) {
        m_connected = false;
        if (m_phase == Phase::Running || m_phase == Phase::Stopping || m_phase == Phase::Aborting) {
            ++m_generation;
            m_stopRequested = false;
            unbind();
        } else if (m_phase != Phase::Idle && m_phase != Phase::Terminal) {
            fail(QStringLiteral("DA service disconnected during login"));
        }
    }
    if (!newOwner.isEmpty()) {
        m_connected = true;
        if (m_phase == Phase::Running || m_phase == Phase::Stopping || m_phase == Phase::Aborting)
            reconnect();
    }
}

void DASessionClient::reconnect()
{
    if (!bind()) {
        Q_EMIT informationMessage(QStringLiteral("Cannot rebind DA monitor; retaining session ownership"));
        return;
    }
    call(QStringLiteral("GetInfo"), {}, [this](const QDBusMessage &message) {
        QDBusPendingReply<QVariantMap> reply = QDBusPendingCall::fromCompletedCall(message);
        ManagedSessionInfo info;
        if (m_phase == Phase::Aborting) {
            if (reply.isError()) {
                if (reply.error().type() == QDBusError::UnknownObject)
                    finishAbort();
                else
                    Q_EMIT informationMessage(QStringLiteral("Cannot recover DA cleanup metadata"));
                return;
            }
            if (!decodeInfo(m_info.objectPath, reply.value(), info, false) || !matches(info)
                    || (!m_info.logindSessionId.isEmpty() && (info.logindSessionId != m_info.logindSessionId
                                                            || info.pid != m_info.pid))) {
                Q_EMIT informationMessage(QStringLiteral("DA cleanup metadata disagrees with retained receipt"));
                return;
            }
            if (terminal(info.state))
                finishAbort();
            else {
                m_info = info;
                requestAbort();
            }
            return;
        }
        if (reply.isError()) {
            if (reply.error().type() == QDBusError::UnknownObject)
                finish();
            else
                Q_EMIT informationMessage(QStringLiteral("Cannot recover DA metadata; retaining session ownership"));
            return;
        }
        if (!decodeInfo(m_info.objectPath, reply.value(), info, false) || !matches(info)
                || info.logindSessionId != m_info.logindSessionId || info.pid != m_info.pid) {
            Q_EMIT informationMessage(QStringLiteral("Recovered DA metadata disagrees with the live session"));
            return;
        }
        if (terminal(info.state)) {
            finish();
            return;
        }
        m_info = info;
        m_phase = info.state == QLatin1String("stopping") ? Phase::Stopping : Phase::Running;
    });
}

QList<ManagedSessionInfo> DASessionClient::managedSessions(const QString &seat, const QDBusConnection &connection)
{
    qDBusRegisterMetaType<QList<QDBusObjectPath>>();
    QList<ManagedSessionInfo> sessions;
    if (!validSeat(seat) || !connection.isConnected())
        return sessions;
    QElapsedTimer budget;
    budget.start();
    QDBusReply<QList<QDBusObjectPath>> list(connection.call(message(root, QStringLiteral("ListSessions")), QDBus::Block, 1000));
    if (!list.isValid() || list.value().size() > 128)
        return sessions;
    for (const auto &path : list.value()) {
        const auto remaining = 3000 - budget.elapsed();
        if (remaining <= 0)
            break;
        if (stableSessionId(path.path()).isEmpty())
            continue;
        QDBusReply<QVariantMap> reply(connection.call(message(path.path(), QStringLiteral("GetInfo")), QDBus::Block,
                                                    static_cast<int>(qMin<qint64>(1000, remaining))));
        ManagedSessionInfo info;
        if (reply.isValid() && decodeInfo(path.path(), reply.value(), info, true) && info.seat == seat)
            sessions.append(info);
    }
    return sessions;
}

bool DASessionClient::adopt(const ManagedSessionInfo &info)
{
    if (m_phase != Phase::Idle || stableSessionId(info.objectPath).isEmpty() || !validText(info.user, 256, false)
            || !validSeat(info.seat) || info.vt == 0 || info.vt > 65535 || info.pid <= 0
            || info.pid > std::numeric_limits<quint32>::max() || !validText(info.logindSessionId, 65536, false)
            || (info.state != QLatin1String("running") && info.state != QLatin1String("stopping")))
        return false;
    m_info = info;
    m_phase = info.state == QLatin1String("stopping") ? Phase::Stopping : Phase::Running;
    if (!bind()) {
        m_phase = Phase::Idle;
        m_info = {};
        return false;
    }
    // Revalidate after subscribing, closing the ListSessions/GetInfo-to-bind race.
    reconnect();
    return true;
}
}
