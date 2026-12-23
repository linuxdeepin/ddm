// Copyright (C) 2026 UnionTech Software Technology Co., Ltd.
// SPDX-License-Identifier: GPL-2.0-or-later

#include "DdeSeatdControl.h"

#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace {

constexpr uint16_t ControlCreateGroupVt = 1;
constexpr uint16_t ControlGroupVtCreated = 100;
constexpr uint16_t ControlVtChanged = 101;

struct ControlHeader {
    uint16_t opcode;
    uint16_t size;
};

struct ControlCreateGroupVtRequest {
    int32_t ownerPid;
    int32_t vt;
    char user[64];
    char session[64];
};

struct ControlGroupVtCreatedEvent {
    int32_t ownerPid;
    int32_t vt;
};

struct ControlVtChangeEvent {
    int32_t oldVt;
    int32_t newVt;
};

bool readAll(int fd, void *data, size_t size)
{
    auto *bytes = static_cast<char *>(data);
    size_t received = 0;
    while (received < size) {
        const ssize_t n = recv(fd, bytes + received, size - received, 0);
        if (n == -1 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        received += static_cast<size_t>(n);
    }
    return true;
}

bool writeAll(int fd, const void *data, size_t size)
{
    const auto *bytes = static_cast<const char *>(data);
    size_t sent = 0;
    while (sent < size) {
        const ssize_t n = send(fd, bytes + sent, size - sent, MSG_NOSIGNAL);
        if (n == -1 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

int listenUnixSocket(const QByteArray &path)
{
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd == -1)
        return -1;

    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    if (path.size() >= static_cast<qsizetype>(sizeof(address.sun_path))) {
        close(fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(address.sun_path, path.constData(), static_cast<size_t>(path.size()) + 1);
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);
    if (bind(fd, reinterpret_cast<sockaddr *>(&address), length) == -1 || listen(fd, 8) == -1) {
        close(fd);
        return -1;
    }
    return fd;
}

int acceptWithTimeout(int listenFd, int timeoutMs)
{
    pollfd pollFd {
        .fd = listenFd,
        .events = POLLIN,
        .revents = 0,
    };
    int result = -1;
    do {
        result = poll(&pollFd, 1, timeoutMs);
    } while (result == -1 && errno == EINTR);
    if (result <= 0 || (pollFd.revents & POLLIN) == 0)
        return -1;
    return accept(listenFd, nullptr, nullptr);
}

bool sendVtChanged(int fd, int oldVt, int newVt)
{
    const ControlHeader header {
        .opcode = ControlVtChanged,
        .size = static_cast<uint16_t>(sizeof(ControlVtChangeEvent)),
    };
    const ControlVtChangeEvent event {
        .oldVt = oldVt,
        .newVt = newVt,
    };
    return writeAll(fd, &header, sizeof(header)) && writeAll(fd, &event, sizeof(event));
}

QString uniqueSocketPath(const QTemporaryDir &dir)
{
    return dir.filePath(QStringLiteral("control.sock"));
}

} // namespace

class TestDdeSeatdControl : public QObject {
    Q_OBJECT

private slots:
    void createGroupVtDoesNotRequireEventSocket();
    void connectEventSocketDoesNotBlock();
    void reconnectsAfterEventSocketDisconnect();
};

void TestDdeSeatdControl::createGroupVtDoesNotRequireEventSocket()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QByteArray path = uniqueSocketPath(dir).toLocal8Bit();
    int listenFd = listenUnixSocket(path);
    QVERIFY(listenFd >= 0);

    std::jthread server([listenFd] {
        const int clientFd = acceptWithTimeout(listenFd, 5000);
        if (clientFd == -1) {
            close(listenFd);
            return;
        }

        ControlHeader header {};
        ControlCreateGroupVtRequest request {};
        const bool requestOk = readAll(clientFd, &header, sizeof(header))
            && header.opcode == ControlCreateGroupVt
            && header.size == sizeof(request)
            && readAll(clientFd, &request, sizeof(request));

        // Make the subsequent event-socket connection fail while the control
        // request has already succeeded.
        close(listenFd);

        if (requestOk) {
            const ControlHeader replyHeader {
                .opcode = ControlGroupVtCreated,
                .size = static_cast<uint16_t>(sizeof(ControlGroupVtCreatedEvent)),
            };
            const ControlGroupVtCreatedEvent event {
                .ownerPid = request.ownerPid,
                .vt = 7,
            };
            writeAll(clientFd, &replyHeader, sizeof(replyHeader));
            writeAll(clientFd, &event, sizeof(event));
        }
        close(clientFd);
    });

    DDM::DdeSeatdControl control(QString::fromLocal8Bit(path), nullptr);
    const int vt = control.createGroupVt(1234, QStringLiteral("user"), QStringLiteral("Session1"));
    QCOMPARE(vt, 7);
    QTest::qWait(50);
}

void TestDdeSeatdControl::connectEventSocketDoesNotBlock()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    DDM::DdeSeatdControl control(uniqueSocketPath(dir), nullptr);

    QElapsedTimer elapsed;
    elapsed.start();
    control.connectEventSocket();
    QVERIFY(elapsed.elapsed() < 100);
    QTest::qWait(50);
}

void TestDdeSeatdControl::reconnectsAfterEventSocketDisconnect()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QByteArray path = uniqueSocketPath(dir).toLocal8Bit();
    const int listenFd = listenUnixSocket(path);
    QVERIFY(listenFd >= 0);

    std::jthread server([listenFd] {
        for (const auto &change : {std::pair{1, 2}, std::pair{2, 3}}) {
            const int clientFd = acceptWithTimeout(listenFd, 5000);
            if (clientFd == -1) {
                close(listenFd);
                return;
            }
            sendVtChanged(clientFd, change.first, change.second);
            close(clientFd);
        }
        close(listenFd);
    });

    DDM::DdeSeatdControl control(QString::fromLocal8Bit(path), nullptr);
    QSignalSpy spy(&control, &DDM::DdeSeatdControl::vtChanged);
    control.connectEventSocket();

    QTRY_COMPARE_WITH_TIMEOUT(spy.count(), 1, 2000);
    QCOMPARE(spy.at(0).at(0).toInt(), 1);
    QCOMPARE(spy.at(0).at(1).toInt(), 2);
    QTRY_COMPARE_WITH_TIMEOUT(spy.count(), 2, 3000);
    QCOMPARE(spy.at(1).at(0).toInt(), 2);
    QCOMPARE(spy.at(1).at(1).toInt(), 3);
}

QTEST_GUILESS_MAIN(TestDdeSeatdControl)
#include "tst_ddeseatdcontrol.moc"
