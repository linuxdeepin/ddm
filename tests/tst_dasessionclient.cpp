// Copyright (C) 2026 UnionTech Software Technology Co., Ltd.
// SPDX-License-Identifier: GPL-2.0-or-later

#include "DASessionClient.h"

#include <QDBusContext>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QFile>
#include <QProcess>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QThread>
#include <QtEndian>
#include <QtTest>
#include <unistd.h>
#include <fcntl.h>
#include <memory>

using namespace DDM;
namespace {
const QString service = QStringLiteral("org.deepin.dde.Authenticate1.LoginManager");
const QString root = QStringLiteral("/org/deepin/dde/Authenticate1/LoginManager");
const QString path = root + QStringLiteral("/Session_0123456789abcdef0123456789abcdef");
}

class SyntheticSession : public QObject, protected QDBusContext {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.deepin.dde.Authenticate1.LoginManager.Session")
public:
    QString user = QStringLiteral("alice"), profile = QStringLiteral("login"), seat = QStringLiteral("seat0");
    QString state = QStringLiteral("ready"), logindId = QStringLiteral("opaque/session-with-no-numeric-id");
    quint32 vt = 7, pid = 1234;
    int authenticateCount = 0, startCount = 0, cancelCount = 0, stopCount = 0;
    bool rejectAuth = false, rejectStart = false, holdAuth = false;
    bool rejectStop = false;
    bool holdStart = false, raceCancelWithStart = false;
    QVariantMap metadataOverrides;
    bool rejectInfo = false;
    QString missingMetadata;
    bool duplicatePrompt = false, startPrompt = false, immediateFinish = false;
    quint32 expectedPrompt = 0;
    QList<QByteArray> frames;
    QStringList receivedArgv;
    DAEnvironment receivedEnvironment;
    int namespaceCount = 0;
    bool namespaceReadable = false;

public Q_SLOTS:
    void Authenticate()
    {
        ++authenticateCount;
        if (rejectAuth) {
            sendErrorReply(QStringLiteral("org.deepin.Error.Authentication"), QStringLiteral("denied"));
            return;
        }
        state = QStringLiteral("authenticating");
        Q_EMIT StateChanged(state);
        if (holdAuth)
            return;
        expectedPrompt = 1;
        Q_EMIT Prompt(0, 4, QStringLiteral("Authentication notice"));
        Q_EMIT Prompt(expectedPrompt, 1, QStringLiteral("Password:"));
        if (duplicatePrompt)
            Q_EMIT Prompt(expectedPrompt, 1, QStringLiteral("Password:"));
    }

    void Respond(quint32 id, const QDBusUnixFileDescriptor &descriptor)
    {
        if (id != expectedPrompt || !descriptor.isValid()) {
            sendErrorReply(QStringLiteral("org.deepin.Error.InvalidPrompt"), QStringLiteral("wrong prompt"));
            return;
        }
        QByteArray frame;
        char bytes[2048];
        // The fixture reads bounded regular descriptors only; never waits on a pipe.
        const ssize_t size = ::pread(descriptor.fileDescriptor(), bytes, sizeof(bytes), 0);
        if (size >= 0)
            frame.append(bytes, static_cast<qsizetype>(size));
        frames.append(frame);
        if (state == QLatin1String("starting")) {
            publishStarted();
        } else if (id == 1) {
            expectedPrompt = 2;
            Q_EMIT Prompt(expectedPrompt, 2, QStringLiteral("Username:"));
        } else {
            expectedPrompt = 0;
            state = QStringLiteral("authenticated");
            Q_EMIT StateChanged(state);
        }
    }

    void Start(const QStringList &argv, const DAEnvironment &environment,
               const DANamespaces &namespaces, const QString &logFile)
    {
        Q_UNUSED(logFile)
        ++startCount;
        receivedArgv = argv;
        receivedEnvironment = environment;
        namespaceCount = namespaces.size();
        if (!namespaces.isEmpty())
            namespaceReadable = ::fcntl(namespaces.first().fileDescriptor(), F_GETFD) >= 0;
        if (rejectStart) {
            sendErrorReply(QStringLiteral("org.deepin.Error.Start"), QStringLiteral("start denied"));
            return;
        }
        state = QStringLiteral("starting");
        Q_EMIT StateChanged(state);
        if (holdStart)
            return;
        if (startPrompt) {
            expectedPrompt = 3;
            Q_EMIT Prompt(expectedPrompt, 1, QStringLiteral("Open session password:"));
        } else {
            publishStarted();
        }
    }

    void Cancel()
    {
        ++cancelCount;
        if (raceCancelWithStart && state == QLatin1String("starting"))
            publishStarted();
        if (state == QLatin1String("running") || state == QLatin1String("stopping")
                || state == QLatin1String("finished") || state == QLatin1String("failed")
                || state == QLatin1String("cancelled")) {
            sendErrorReply(QStringLiteral("org.deepin.Error.Operation"), QStringLiteral("Cancel only applies to unfinished attempts"));
            return;
        }
        state = QStringLiteral("cancelled");
        Q_EMIT StateChanged(state);
    }

    void Stop()
    {
        ++stopCount;
        if (rejectStop) {
            sendErrorReply(QStringLiteral("org.deepin.Error.Stop"), QStringLiteral("cleanup unavailable"));
            return;
        }
        state = QStringLiteral("finished");
        Q_EMIT StateChanged(state);
        Q_EMIT Finished(0, 0);
    }

    QVariantMap GetInfo()
    {
        if (rejectInfo) {
            sendErrorReply(QStringLiteral("org.deepin.Error.Transport"), QStringLiteral("metadata temporarily unavailable"));
            return {};
        }
        QVariantMap values{{QStringLiteral("User"), user},
                {QStringLiteral("Profile"), profile}, {QStringLiteral("Seat"), seat},
                {QStringLiteral("VT"), vt}, {QStringLiteral("State"), state},
                {QStringLiteral("LogindSessionID"), logindId}, {QStringLiteral("PID"), pid},
                {QStringLiteral("ExitCode"), 0}, {QStringLiteral("ExitSignal"), 0},
                {QStringLiteral("Error"), QString()}};
        for (auto it = metadataOverrides.cbegin(); it != metadataOverrides.cend(); ++it)
            values.insert(it.key(), it.value());
        if (!missingMetadata.isEmpty())
            values.remove(missingMetadata);
        return values;
    }

Q_SIGNALS:
    void Prompt(quint32 id, int style, const QString &message);
    void StateChanged(const QString &state);
    void Started(const QString &id, quint32 pid);
    void Finished(int exitCode, int exitSignal);
    void Failed(const QString &phase, int code, const QString &message);

private:
    void publishStarted()
    {
        expectedPrompt = 0;
        state = QStringLiteral("running");
        Q_EMIT StateChanged(state);
        Q_EMIT Started(logindId, pid);
        if (immediateFinish) {
            state = QStringLiteral("finished");
            Q_EMIT StateChanged(state);
            Q_EMIT Finished(0, 0);
        }
    }
};

class SyntheticManager : public QObject {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.deepin.dde.Authenticate1.LoginManager")
public:
    SyntheticSession session;
    int createCount = 0;
public Q_SLOTS:
    QDBusObjectPath CreateLogin(const QString &user, const QString &profile, const QString &seat, quint32 vt)
    {
        ++createCount;
        session.user = user;
        session.profile = profile;
        session.seat = seat;
        session.vt = vt;
        return QDBusObjectPath(path);
    }
    QList<QDBusObjectPath> ListSessions() { return {QDBusObjectPath(path)}; }
};

class TestDASessionClient : public QObject {
    Q_OBJECT
private:
    QTemporaryDir directory;
    QProcess daemon;
    QString address, clientName, backendName;
    QThread backendThread;
    QObject *worker = nullptr;
    SyntheticManager *backend = nullptr;
    std::unique_ptr<QDBusConnection> clientBus, backendBus;
    int serial = 0;

    template<typename F> void onBackend(F fn)
    {
        QMetaObject::invokeMethod(worker, [this, fn] { fn(*backend); }, Qt::BlockingQueuedConnection);
    }

    void dropBackend()
    {
        onBackend([this](SyntheticManager &) {
            backendBus->unregisterService(service);
            backendBus->unregisterObject(root);
            backendBus->unregisterObject(path);
            backendBus.reset();
            QDBusConnection::disconnectFromBus(backendName);
        });
    }

    void resumeBackend(bool exposeSession = true)
    {
        bool registered = false;
        onBackend([this, exposeSession, &registered](SyntheticManager &) {
            backendBus = std::make_unique<QDBusConnection>(QDBusConnection::connectToBus(address, backendName));
            registered = backendBus->registerObject(root, backend, QDBusConnection::ExportAllSlots)
                    && (!exposeSession || backendBus->registerObject(path, &backend->session,
                        QDBusConnection::ExportAllSlots | QDBusConnection::ExportAllSignals))
                    && backendBus->registerService(service);
        });
        QVERIFY(registered);
    }

    static QByteArray payload(const QByteArray &frame)
    {
        if (frame.size() < 4)
            return {};
        const auto length = qFromLittleEndian<quint32>(reinterpret_cast<const uchar *>(frame.constData()));
        if (length != static_cast<quint32>(frame.size() - 4))
            return {};
        return frame.mid(4);
    }

    void authenticate(DASessionClient &client, const QByteArray &secret = QByteArray("real credential"))
    {
        QSignalSpy authenticated(&client, &DASessionClient::authenticationFinished);
        client.authenticate(QStringLiteral("alice"), QStringLiteral("login"), QStringLiteral("seat0"), 7, secret);
        QTRY_COMPARE_WITH_TIMEOUT(authenticated.count(), 1, 2000);
        QVERIFY(authenticated.first().first().toBool());
    }

    void start(DASessionClient &client)
    {
        QSignalSpy started(&client, &DASessionClient::sessionStarted);
        client.start({QStringLiteral("/usr/bin/example-desktop"), QStringLiteral("argument with spaces")},
                     {{QStringLiteral("PATH"), QStringLiteral("/usr/local/bin:/usr/bin")}}, {}, QString());
        QTRY_COMPARE_WITH_TIMEOUT(started.count(), 1, 2000);
    }

private Q_SLOTS:
    void initTestCase()
    {
        qDBusRegisterMetaType<DAEnvironment>();
        qDBusRegisterMetaType<DANamespaces>();
        qDBusRegisterMetaType<QList<QDBusObjectPath>>();
        QVERIFY(directory.isValid());
        const QString installed = QStandardPaths::findExecutable(QStringLiteral("dbus-daemon"));
        QVERIFY2(!installed.isEmpty(), "dbus-daemon is required for private-bus tests");
        const QString copy = directory.filePath(QStringLiteral("private-dbus-daemon"));
        QVERIFY(QFile::copy(installed, copy));
        QVERIFY(QFile::setPermissions(copy, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        daemon.setProgram(copy);
        daemon.setArguments({QStringLiteral("--session"), QStringLiteral("--nofork"),
                             QStringLiteral("--nopidfile"), QStringLiteral("--print-address=1")});
        daemon.start();
        QVERIFY(daemon.waitForStarted(2000));
        QVERIFY(daemon.waitForReadyRead(2000));
        address = QString::fromUtf8(daemon.readLine()).trimmed();
        QVERIFY(address.startsWith(QLatin1String("unix:")));
    }

    void init()
    {
        clientName = QStringLiteral("da-client-%1").arg(++serial);
        backendName = QStringLiteral("da-backend-%1").arg(serial);
        clientBus = std::make_unique<QDBusConnection>(QDBusConnection::connectToBus(address, clientName));
        QVERIFY(clientBus->isConnected());
        worker = new QObject;
        worker->moveToThread(&backendThread);
        backendThread.start();
        bool registered = false;
        QMetaObject::invokeMethod(worker, [this, &registered] {
            backendBus = std::make_unique<QDBusConnection>(QDBusConnection::connectToBus(address, backendName));
            backend = new SyntheticManager;
            backend->setParent(worker);
            registered = backendBus->registerObject(root, backend, QDBusConnection::ExportAllSlots)
                    && backendBus->registerObject(path, &backend->session,
                        QDBusConnection::ExportAllSlots | QDBusConnection::ExportAllSignals)
                    && backendBus->registerService(service);
        }, Qt::BlockingQueuedConnection);
        QVERIFY(registered);
    }

    void cleanup()
    {
        if (worker) {
            QMetaObject::invokeMethod(worker, [this] {
                if (backendBus) {
                    backendBus->unregisterService(service);
                    backendBus->unregisterObject(root);
                    backendBus->unregisterObject(path);
                    backendBus.reset();
                    QDBusConnection::disconnectFromBus(backendName);
                }
                delete backend;
                backend = nullptr;
            }, Qt::BlockingQueuedConnection);
            connect(&backendThread, &QThread::finished, worker, &QObject::deleteLater);
            backendThread.quit();
            QVERIFY(backendThread.wait(2000));
            worker = nullptr;
        }
        clientBus.reset();
        QDBusConnection::disconnectFromBus(clientName);
    }

    void cleanupTestCase()
    {
        daemon.terminate();
        if (!daemon.waitForFinished(1000)) {
            daemon.kill();
            QVERIFY(daemon.waitForFinished(1000));
        }
    }

    void successfulFDExchangeAndLaunch()
    {
        const QByteArray secret("pa\0ss", 5);
        onBackend([](SyntheticManager &manager) { manager.session.startPrompt = true; });
        DASessionClient client(*clientBus);
        QStringList order;
        connect(&client, &DASessionClient::authenticationFinished, this, [&order] { order.append(QStringLiteral("auth")); });
        connect(&client, &DASessionClient::sessionStarted, this, [&order] { order.append(QStringLiteral("start")); });
        QSignalSpy messages(&client, &DASessionClient::informationMessage);
        authenticate(client, secret);
        QCOMPARE(client.sessionId(), QStringLiteral("Session0123456789abcdef0123456789abcdef"));
        QVERIFY(!client.isBusy());
        const QString ns = directory.filePath(QStringLiteral("namespace-fixture"));
        QFile file(ns);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.close();
        QSignalSpy started(&client, &DASessionClient::sessionStarted);
        client.start({QStringLiteral("/usr/bin/example-desktop"), QStringLiteral("two words"), QStringLiteral("非ASCII")},
                     {{QStringLiteral("PATH"), QStringLiteral("/custom/bin:/usr/bin")},
                      {QStringLiteral("XDG_SESSION_TYPE"), QStringLiteral("wayland")}}, {ns}, QString());
        QTRY_COMPARE_WITH_TIMEOUT(started.count(), 1, 2000);
        QCOMPARE(order, QStringList({QStringLiteral("auth"), QStringLiteral("start")}));
        QCOMPARE(client.info().logindSessionId, QStringLiteral("opaque/session-with-no-numeric-id"));
        QCOMPARE(client.info().pid, qint64(1234));
        QCOMPARE(messages.count(), 1);
        onBackend([&](SyntheticManager &manager) {
            QCOMPARE(manager.session.frames.size(), 3);
            QCOMPARE(payload(manager.session.frames[0]), secret);
            QCOMPARE(payload(manager.session.frames[1]), QByteArray("alice"));
            QCOMPARE(payload(manager.session.frames[2]), secret);
            QCOMPARE(manager.session.receivedArgv, QStringList({QStringLiteral("/usr/bin/example-desktop"), QStringLiteral("two words"), QStringLiteral("非ASCII")}));
            QCOMPARE(manager.session.receivedEnvironment.value(QStringLiteral("PATH")), QStringLiteral("/custom/bin:/usr/bin"));
            QCOMPARE(manager.session.namespaceCount, 1);
            QVERIFY(manager.session.namespaceReadable);
        });
        QSignalSpy finished(&client, &DASessionClient::sessionFinished);
        QVERIFY(client.stop());
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 2000);
    }

    void authenticationFailure()
    {
        onBackend([](SyntheticManager &manager) { manager.session.rejectAuth = true; });
        DASessionClient client(*clientBus);
        QSignalSpy result(&client, &DASessionClient::authenticationFinished);
        client.authenticate(QStringLiteral("alice"), QStringLiteral("login"), QStringLiteral("seat0"), 7, QByteArray("password"));
        QTRY_COMPARE_WITH_TIMEOUT(result.count(), 1, 2000);
        QVERIFY(!result.first().first().toBool());
        QVERIFY(!client.isBusy());
    }

    void startFailure()
    {
        onBackend([](SyntheticManager &manager) { manager.session.rejectStart = true; });
        DASessionClient client(*clientBus);
        authenticate(client);
        QSignalSpy result(&client, &DASessionClient::sessionStartFailed);
        QSignalSpy started(&client, &DASessionClient::sessionStarted);
        client.start({QStringLiteral("/usr/bin/desktop")}, {}, {}, QString());
        QTRY_COMPARE_WITH_TIMEOUT(result.count(), 1, 2000);
        QCOMPARE(started.count(), 0);
    }

    void invalidRuntimeReceipt_data()
    {
        QTest::addColumn<QString>("key");
        QTest::addColumn<QVariant>("value");
        QTest::newRow("different user") << QStringLiteral("User") << QVariant(QStringLiteral("mallory"));
        QTest::newRow("different seat") << QStringLiteral("Seat") << QVariant(QStringLiteral("seat1"));
        QTest::newRow("different VT") << QStringLiteral("VT") << QVariant(quint32(8));
        QTest::newRow("wrong PID type") << QStringLiteral("PID") << QVariant(QStringLiteral("1234"));
        QTest::newRow("zero PID") << QStringLiteral("PID") << QVariant(quint32(0));
        QTest::newRow("empty logind ID") << QStringLiteral("LogindSessionID") << QVariant(QString());
        QTest::newRow("different profile") << QStringLiteral("Profile") << QVariant(QStringLiteral("autologin"));
        QTest::newRow("non-running state") << QStringLiteral("State") << QVariant(QStringLiteral("authenticated"));
        QTest::newRow("wrong exit type") << QStringLiteral("ExitCode") << QVariant(quint32(0));
        QTest::newRow("missing error") << QStringLiteral("Error") << QVariant();
    }

    void invalidRuntimeReceipt()
    {
        QFETCH(QString, key);
        QFETCH(QVariant, value);
        onBackend([&](SyntheticManager &manager) {
            if (value.isValid())
                manager.session.metadataOverrides.insert(key, value);
            else
                manager.session.missingMetadata = key;
        });
        DASessionClient client(*clientBus);
        authenticate(client);
        QSignalSpy result(&client, &DASessionClient::sessionStartFailed);
        QSignalSpy started(&client, &DASessionClient::sessionStarted);
        client.start({QStringLiteral("/usr/bin/desktop")}, {}, {}, QString());
        QTRY_COMPARE_WITH_TIMEOUT(result.count(), 1, 2000);
        QCOMPARE(started.count(), 0);
    }

    void invalidReceiptRetainsOwnershipUntilRecovery()
    {
        onBackend([](SyntheticManager &manager) {
            manager.session.metadataOverrides.insert(QStringLiteral("User"), QStringLiteral("mallory"));
            manager.session.rejectStop = true;
        });
        DASessionClient client(*clientBus);
        authenticate(client);
        QSignalSpy failed(&client, &DASessionClient::sessionStartFailed);
        QSignalSpy started(&client, &DASessionClient::sessionStarted);
        QSignalSpy messages(&client, &DASessionClient::informationMessage);
        client.start({QStringLiteral("/usr/bin/desktop")}, {}, {}, QString());
        QTRY_VERIFY_WITH_TIMEOUT(messages.count() >= 2, 2000);
        QCOMPARE(started.count(), 0);
        QCOMPARE(failed.count(), 0);
        QCOMPARE(client.info().logindSessionId, QStringLiteral("opaque/session-with-no-numeric-id"));
        QCOMPARE(client.info().pid, qint64(1234));
        dropBackend();
        onBackend([](SyntheticManager &manager) {
            manager.session.metadataOverrides.clear();
            manager.session.rejectStop = false;
        });
        resumeBackend();
        QTRY_COMPARE_WITH_TIMEOUT(failed.count(), 1, 2000);
        onBackend([](SyntheticManager &manager) {
            QCOMPARE(manager.session.stopCount, 2);
            QCOMPARE(manager.session.state, QStringLiteral("finished"));
        });
    }

    void duplicateAndOutOfOrderCalls()
    {
        DASessionClient client(*clientBus);
        client.start({QStringLiteral("/usr/bin/desktop")}, {}, {}, QString());
        QSignalSpy result(&client, &DASessionClient::authenticationFinished);
        client.authenticate(QStringLiteral("alice"), QStringLiteral("login"), QStringLiteral("seat0"), 7, QByteArray("correct"));
        client.authenticate(QStringLiteral("mallory"), QStringLiteral("login"), QStringLiteral("seat0"), 7, QByteArray("wrong"));
        QTRY_COMPARE_WITH_TIMEOUT(result.count(), 1, 2000);
        QVERIFY(result.first().first().toBool());
        start(client);
        client.start({QStringLiteral("/usr/bin/other")}, {}, {}, QString());
        onBackend([](SyntheticManager &manager) {
            QCOMPARE(manager.createCount, 1);
            QCOMPARE(manager.session.authenticateCount, 1);
            QCOMPARE(manager.session.startCount, 1);
            QCOMPARE(payload(manager.session.frames.first()), QByteArray("correct"));
        });
    }

    void accountPolicyFailureSignal()
    {
        onBackend([](SyntheticManager &manager) { manager.session.holdAuth = true; });
        DASessionClient client(*clientBus);
        QSignalSpy result(&client, &DASessionClient::authenticationFinished);
        QSignalSpy messages(&client, &DASessionClient::informationMessage);
        client.authenticate(QStringLiteral("alice"), QStringLiteral("login"), QStringLiteral("seat0"), 7, QByteArray("secret"));
        bool authenticating = false;
        QTRY_VERIFY_WITH_TIMEOUT((onBackend([&](SyntheticManager &manager) {
            authenticating = manager.session.authenticateCount == 1;
        }), authenticating), 2000);
        onBackend([](SyntheticManager &manager) {
            manager.session.state = QStringLiteral("failed");
            Q_EMIT manager.session.StateChanged(manager.session.state);
            Q_EMIT manager.session.Failed(QStringLiteral("account"), 13, QStringLiteral("Account expired"));
        });
        QTRY_COMPARE_WITH_TIMEOUT(result.count(), 1, 2000);
        QVERIFY(!result.first().first().toBool());
        QVERIFY(!messages.isEmpty());
    }

    void destructionDuringCreateCancelsReturnedObject()
    {
        {
            DASessionClient client(*clientBus);
            client.authenticate(QStringLiteral("alice"), QStringLiteral("login"), QStringLiteral("seat0"), 7, QByteArray("secret"));
        }
        bool cancelled = false;
        QTRY_VERIFY_WITH_TIMEOUT((onBackend([&](SyntheticManager &manager) {
            cancelled = manager.session.cancelCount == 1;
        }), cancelled), 2000);
        onBackend([](SyntheticManager &manager) {
            QCOMPARE(manager.createCount, 1);
            QCOMPARE(manager.session.authenticateCount, 0);
        });
    }

    void duplicatePromptFails()
    {
        onBackend([](SyntheticManager &manager) { manager.session.duplicatePrompt = true; });
        DASessionClient client(*clientBus);
        QSignalSpy result(&client, &DASessionClient::authenticationFinished);
        client.authenticate(QStringLiteral("alice"), QStringLiteral("login"), QStringLiteral("seat0"), 7, QByteArray("secret"));
        QTRY_COMPARE_WITH_TIMEOUT(result.count(), 1, 2000);
        QVERIFY(!result.first().first().toBool());
    }

    void cancelPendingAuthentication()
    {
        onBackend([](SyntheticManager &manager) { manager.session.holdAuth = true; });
        DASessionClient client(*clientBus);
        QSignalSpy result(&client, &DASessionClient::authenticationFinished);
        client.authenticate(QStringLiteral("alice"), QStringLiteral("login"), QStringLiteral("seat0"), 7, QByteArray("secret"));
        QTRY_VERIFY_WITH_TIMEOUT(!client.objectPath().isEmpty(), 2000);
        client.cancel();
        QVERIFY(!client.isBusy());
        bool cancelled = false;
        QTRY_VERIFY_WITH_TIMEOUT((onBackend([&](SyntheticManager &manager) { cancelled = manager.session.cancelCount == 1; }), cancelled), 2000);
        QCOMPARE(result.count(), 0);
    }

    void cancelRacingAcceptedStart()
    {
        onBackend([](SyntheticManager &manager) {
            manager.session.holdStart = true;
            manager.session.raceCancelWithStart = true;
        });
        DASessionClient client(*clientBus);
        authenticate(client);
        QSignalSpy failed(&client, &DASessionClient::sessionStartFailed);
        QSignalSpy started(&client, &DASessionClient::sessionStarted);
        client.start({QStringLiteral("/usr/bin/desktop")}, {}, {}, QString());
        bool submitted = false;
        QTRY_VERIFY_WITH_TIMEOUT((onBackend([&](SyntheticManager &manager) {
            submitted = manager.session.startCount == 1;
        }), submitted), 2000);
        client.cancel();
        QTRY_COMPARE_WITH_TIMEOUT(failed.count(), 1, 2000);
        QCOMPARE(started.count(), 0);
        onBackend([](SyntheticManager &manager) {
            QCOMPARE(manager.session.cancelCount, 1);
            QCOMPARE(manager.session.stopCount, 1);
            QCOMPARE(manager.session.state, QStringLiteral("finished"));
        });
    }

    void disconnectDuringAuthenticationFails()
    {
        onBackend([](SyntheticManager &manager) { manager.session.holdAuth = true; });
        DASessionClient client(*clientBus);
        QSignalSpy result(&client, &DASessionClient::authenticationFinished);
        client.authenticate(QStringLiteral("alice"), QStringLiteral("login"), QStringLiteral("seat0"), 7, QByteArray("secret"));
        QTRY_VERIFY_WITH_TIMEOUT(!client.objectPath().isEmpty(), 2000);
        bool authenticating = false;
        QTRY_VERIFY_WITH_TIMEOUT((onBackend([&](SyntheticManager &manager) {
            authenticating = manager.session.authenticateCount == 1;
        }), authenticating), 2000);
        dropBackend();
        QTRY_COMPARE_WITH_TIMEOUT(result.count(), 1, 2000);
        QVERIFY(!result.first().first().toBool());
        resumeBackend();
        onBackend([](SyntheticManager &manager) { QCOMPARE(manager.session.authenticateCount, 1); });
    }

    void brokerRestartAndManagedAdoption()
    {
        DASessionClient client(*clientBus);
        authenticate(client);
        start(client);
        QSignalSpy finished(&client, &DASessionClient::sessionFinished);
        QSignalSpy messages(&client, &DASessionClient::informationMessage);
        dropBackend();
        QTest::qWait(50);
        QCOMPARE(finished.count(), 0);
        resumeBackend();
        const auto sessions = DASessionClient::managedSessions(QStringLiteral("seat0"), *clientBus);
        QCOMPARE(sessions.size(), 1);
        QCOMPARE(sessions.first().logindSessionId, client.info().logindSessionId);
        DASessionClient adopted(*clientBus);
        QVERIFY(adopted.adopt(sessions.first()));
        QCOMPARE(adopted.sessionId(), client.sessionId());
        QSignalSpy adoptedFinished(&adopted, &DASessionClient::sessionFinished);
        onBackend([](SyntheticManager &manager) {
            QCOMPARE(manager.session.authenticateCount, 1);
            QCOMPARE(manager.session.startCount, 1);
            manager.session.Stop();
        });
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 2000);
        QTRY_COMPARE_WITH_TIMEOUT(adoptedFinished.count(), 1, 2000);
        QCOMPARE(messages.count(), 0);
    }

    void terminalAfterBrokerRestart()
    {
        DASessionClient client(*clientBus);
        authenticate(client);
        start(client);
        QSignalSpy finished(&client, &DASessionClient::sessionFinished);
        dropBackend();
        onBackend([](SyntheticManager &manager) { manager.session.state = QStringLiteral("finished"); });
        QTest::qWait(50);
        QCOMPARE(finished.count(), 0);
        resumeBackend();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 2000);
    }

    void recoveryErrorDoesNotFinishLiveSession()
    {
        DASessionClient client(*clientBus);
        authenticate(client);
        start(client);
        const auto receipt = client.info();
        QSignalSpy finished(&client, &DASessionClient::sessionFinished);
        QSignalSpy messages(&client, &DASessionClient::informationMessage);
        dropBackend();
        onBackend([](SyntheticManager &manager) { manager.session.rejectInfo = true; });
        resumeBackend();
        QTRY_VERIFY_WITH_TIMEOUT(!messages.isEmpty(), 2000);
        QCOMPARE(finished.count(), 0);
        QCOMPARE(client.info().logindSessionId, receipt.logindSessionId);
        dropBackend();
        onBackend([](SyntheticManager &manager) { manager.session.rejectInfo = false; });
        resumeBackend();
        onBackend([](SyntheticManager &manager) { manager.session.Stop(); });
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 2000);
    }

    void invalidRecoveryMetadataDoesNotReleaseSession()
    {
        DASessionClient client(*clientBus);
        authenticate(client);
        start(client);
        const auto receipt = client.info();
        QSignalSpy finished(&client, &DASessionClient::sessionFinished);
        QSignalSpy messages(&client, &DASessionClient::informationMessage);
        dropBackend();
        onBackend([](SyntheticManager &manager) { manager.session.metadataOverrides.insert(QStringLiteral("PID"), quint32(9999)); });
        resumeBackend();
        QTRY_VERIFY_WITH_TIMEOUT(!messages.isEmpty(), 2000);
        QCOMPARE(finished.count(), 0);
        QCOMPARE(client.info().pid, receipt.pid);
        dropBackend();
        onBackend([](SyntheticManager &manager) { manager.session.metadataOverrides.clear(); });
        resumeBackend();
        onBackend([](SyntheticManager &manager) { manager.session.Stop(); });
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 2000);
    }

    void immediateExitPreservesStartOrder()
    {
        onBackend([](SyntheticManager &manager) { manager.session.immediateFinish = true; });
        DASessionClient client(*clientBus);
        authenticate(client);
        QStringList order;
        connect(&client, &DASessionClient::sessionStarted, this, [&] { order.append(QStringLiteral("start")); });
        connect(&client, &DASessionClient::sessionFinished, this, [&] { order.append(QStringLiteral("finish")); });
        client.start({QStringLiteral("/usr/bin/desktop")}, {}, {}, QString());
        QTRY_COMPARE_WITH_TIMEOUT(order.size(), 2, 2000);
        QCOMPARE(order, QStringList({QStringLiteral("start"), QStringLiteral("finish")}));
    }

    void missingObjectAfterRestartFinishes()
    {
        DASessionClient client(*clientBus);
        authenticate(client);
        start(client);
        QSignalSpy finished(&client, &DASessionClient::sessionFinished);
        dropBackend();
        QTest::qWait(50);
        QCOMPARE(finished.count(), 0);
        resumeBackend(false);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 2000);
    }

    void runningDestructorDetaches()
    {
        {
            DASessionClient client(*clientBus);
            authenticate(client);
            start(client);
        }
        const auto sessions = DASessionClient::managedSessions(QStringLiteral("seat0"), *clientBus);
        QCOMPARE(sessions.size(), 1);
        onBackend([](SyntheticManager &manager) {
            QCOMPARE(manager.session.cancelCount, 0);
            QCOMPARE(manager.session.stopCount, 0);
            QCOMPARE(manager.session.state, QStringLiteral("running"));
        });
    }

    void maximumCredentialFrame()
    {
        const QByteArray secret(1024, 's');
        DASessionClient client(*clientBus);
        authenticate(client, secret);
        onBackend([&](SyntheticManager &manager) {
            QCOMPARE(manager.session.frames.first().size(), 1028);
            QCOMPARE(payload(manager.session.frames.first()), secret);
        });
    }

    void secretSizeLimit()
    {
        DASessionClient client(*clientBus);
        QSignalSpy authenticated(&client, &DASessionClient::authenticationFinished);
        client.authenticate(QStringLiteral("alice"), QStringLiteral("login"), QStringLiteral("seat0"), 7, QByteArray(1025, 'x'));
        QCOMPARE(authenticated.count(), 1);
        QVERIFY(!authenticated.first().first().toBool());
        onBackend([](SyntheticManager &manager) { QCOMPARE(manager.createCount, 0); });
    }

    void invalidPayloads_data()
    {
        QTest::addColumn<int>("kind");
        QTest::newRow("relative executable") << 0;
        QTest::newRow("reserved environment") << 1;
        QTest::newRow("too many namespaces") << 2;
        QTest::newRow("missing namespace") << 3;
    }

    void invalidPayloads()
    {
        QFETCH(int, kind);
        DASessionClient client(*clientBus);
        authenticate(client);
        QStringList argv{QStringLiteral("/usr/bin/desktop")}, namespaces;
        DAEnvironment environment;
        if (kind == 0)
            argv[0] = QStringLiteral("desktop");
        if (kind == 1)
            environment.insert(QStringLiteral("HOME"), QStringLiteral("/wrong"));
        if (kind == 2) {
            for (int i = 0; i < 17; ++i)
                namespaces.append(QStringLiteral("/proc/self/ns/mnt"));
        }
        if (kind == 3)
            namespaces.append(directory.filePath(QStringLiteral("missing-namespace")));
        QSignalSpy failed(&client, &DASessionClient::sessionStartFailed);
        client.start(argv, environment, namespaces, QString());
        QCOMPARE(failed.count(), 1);
        onBackend([](SyntheticManager &manager) { QCOMPARE(manager.session.startCount, 0); });
    }
};

QTEST_GUILESS_MAIN(TestDASessionClient)
#include "tst_dasessionclient.moc"
