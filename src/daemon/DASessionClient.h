// Copyright (C) 2026 UnionTech Software Technology Co., Ltd.
// SPDX-License-Identifier: GPL-2.0-or-later

#ifndef DDM_DASESSIONCLIENT_H
#define DDM_DASESSIONCLIENT_H

#include <QDBusConnection>
#include <QDBusMessage>
#include <QMap>
#include <QStringList>
#include <QDBusUnixFileDescriptor>
#include <QObject>
#include <QTimer>
#include <functional>

class QDBusServiceWatcher;

namespace DDM {

struct ManagedSessionInfo {
    QString objectPath, user, seat, logindSessionId, state;
    quint32 vt = 0;
    qint64 pid = 0;
};

using DAEnvironment = QMap<QString, QString>;
using DANamespaces = QList<QDBusUnixFileDescriptor>;

// The only production transport is the system bus. Injection is for isolated bus tests.
class DASessionClient : public QObject {
    Q_OBJECT
public:
    explicit DASessionClient(QObject *parent = nullptr);
    explicit DASessionClient(const QDBusConnection &connection, QObject *parent = nullptr);
    ~DASessionClient() override;

    void authenticate(const QString &user, const QString &profile, const QString &seat,
                      quint32 vt, const QByteArray &secret);
    void start(const QStringList &argv, const DAEnvironment &environment,
               const QStringList &namespacePaths, const QString &logFile);
    void cancel();
    bool stop();
    bool isBusy() const;
    QString objectPath() const { return m_info.objectPath; }
    QString sessionId() const;
    ManagedSessionInfo info() const { return m_info; }
    bool adopt(const ManagedSessionInfo &info);
    static QList<ManagedSessionInfo> managedSessions(const QString &seat,
                                                    const QDBusConnection &connection = QDBusConnection::systemBus());
    static QString stableSessionId(const QString &objectPath);
    static bool reservedEnvironmentKey(const QString &key);

Q_SIGNALS:
    void authenticationFinished(bool success);
    void sessionStarted();
    void sessionStartFailed();
    void sessionFinished();
    void informationMessage(const QString &message);

private Q_SLOTS:
    void prompt(quint32 id, int style, const QString &message);
    void stateChanged(const QString &state);
    void started(const QString &id, quint32 pid);
    void finished(int exitCode, int exitSignal);
    void failed(const QString &phase, int code, const QString &message);
    void ownerChanged(const QString &service, const QString &oldOwner, const QString &newOwner);

private:
    enum class Phase { Idle, Creating, Authenticating, Authenticated, Starting, Running, Stopping, Aborting, Terminal };
    void call(const QString &method, const QVariantList &arguments,
              std::function<void(const QDBusMessage &)> completion);
    bool bind();
    void unbind();
    void fail(const QString &message);
    void finish();
    void clearSecret();
    void readReceipt(const QString &id, quint32 pid);
    void reconnect();
    void abortStart(const QString &message);
    void requestAbort();
    void finishAbort();
    static bool decodeInfo(const QString &path, const QVariantMap &values, ManagedSessionInfo &info,
                           bool runningOnly);
    bool matches(const ManagedSessionInfo &info) const;

    QDBusConnection m_bus;
    QDBusServiceWatcher *m_serviceWatcher;
    QTimer m_deadline;
    ManagedSessionInfo m_info;
    QString m_profile;
    QByteArray m_secret;
    Phase m_phase = Phase::Idle;
    quint64 m_generation = 0;
    quint32 m_lastPrompt = 0;
    bool m_bound = false;
    bool m_connected = true;
    bool m_receiptPending = false;
    bool m_finishPending = false;
    bool m_terminalReceipt = false;
    bool m_startSubmitted = false;
    bool m_stopRequested = false;
};
}

Q_DECLARE_METATYPE(DDM::DAEnvironment)
Q_DECLARE_METATYPE(DDM::DANamespaces)

#endif
