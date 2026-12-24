/***************************************************************************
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

#include "SignalHandler.h"

#include <QCoreApplication>
#include <QDebug>
#include <QSocketNotifier>

#include <signal.h>
#include <unistd.h>
#include <mutex>

#include <sys/socket.h>

namespace DDM {
    int sighupFd[2] { -1, -1 };
    int sigintFd[2] { -1, -1 };
    int sigtermFd[2] { -1, -1 };

    SignalHandler::SignalHandler(QObject *parent) : QObject(parent) {
        initialize();

        // If it's done before creating the QCoreApplication, it just will not work
        Q_ASSERT(QCoreApplication::instance());

        if (sighupFd[1] >= 0) {
            snhup = new QSocketNotifier(sighupFd[1], QSocketNotifier::Read, this);
            connect(snhup, &QSocketNotifier::activated, this, &SignalHandler::handleSighup);
        }

        if (sigintFd[1] >= 0) {
            snint = new QSocketNotifier(sigintFd[1], QSocketNotifier::Read, this);
            connect(snint, &QSocketNotifier::activated, this, &SignalHandler::handleSigint);
        }

        if (sigtermFd[1] >= 0) {
            snterm = new QSocketNotifier(sigtermFd[1], QSocketNotifier::Read, this);
            connect(snterm, &QSocketNotifier::activated, this, &SignalHandler::handleSigterm);
        }
    }

    SignalHandler::~SignalHandler() {
        struct sigaction sa_default = { };
        sa_default.sa_handler = SIG_DFL;
        sigaction(SIGHUP, &sa_default, NULL);
        sigaction(SIGINT, &sa_default, NULL);
        sigaction(SIGTERM, &sa_default, NULL);
        if (snhup)
            snhup->setEnabled(false);
        if (snint)
            snint->setEnabled(false);
        if (snterm)
            snterm->setEnabled(false);
        if (sighupFd[0] >= 0)
            ::close(sighupFd[0]);
        if (sighupFd[1] >= 0)
            ::close(sighupFd[1]);
        if (sigintFd[0] >= 0)
            ::close(sigintFd[0]);
        if (sigintFd[1] >= 0)
            ::close(sigintFd[1]);
        if (sigtermFd[0] >= 0)
            ::close(sigtermFd[0]);
        if (sigtermFd[1] >= 0)
            ::close(sigtermFd[1]);
    }

    void SignalHandler::initialize() {
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sighupFd)) {
            qCritical() << "Failed to create socket pair for SIGHUP handling.";
            sighupFd[0] = sighupFd[1] = -1;
        } else {
            struct sigaction sighup = { };
            sighup.sa_handler = SignalHandler::hupSignalHandler;
            sigemptyset(&sighup.sa_mask);
            sighup.sa_flags = SA_RESTART;

            if (sigaction(SIGHUP, &sighup, 0) < 0) {
                qCritical() << "Failed to set up SIGHUP handler.";
                ::close(sighupFd[0]);
                ::close(sighupFd[1]);
                sighupFd[0] = sighupFd[1] = -1;
            }
        }

        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sigintFd)) {
            qCritical() << "Failed to create socket pair for SIGINT handling.";
            sigintFd[0] = sigintFd[1] = -1;
        } else {
            struct sigaction sigint = { };
            sigint.sa_handler = SignalHandler::intSignalHandler;
            sigemptyset(&sigint.sa_mask);
            sigint.sa_flags = SA_RESTART;

            if (sigaction(SIGINT, &sigint, 0) < 0) {
                qCritical() << "Failed to set up SIGINT handler.";
                ::close(sigintFd[0]);
                ::close(sigintFd[1]);
                sigintFd[0] = sigintFd[1] = -1;
            }
        }

        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sigtermFd)) {
            qCritical() << "Failed to create socket pair for SIGTERM handling.";
            sigtermFd[0] = sigtermFd[1] = -1;
        } else {
            struct sigaction sigterm = { };
            sigterm.sa_handler = SignalHandler::termSignalHandler;
            sigemptyset(&sigterm.sa_mask);
            sigterm.sa_flags = SA_RESTART;

            if (sigaction(SIGTERM, &sigterm, 0) < 0) {
                qCritical() << "Failed to set up SIGTERM handler.";
                ::close(sigtermFd[0]);
                ::close(sigtermFd[1]);
                sigtermFd[0] = sigtermFd[1] = -1;
            }
        }
    }

    void SignalHandler::hupSignalHandler(int) {
        if (sighupFd[0] < 0)
            return;
        char a = 1;
        if (::write(sighupFd[0], &a, sizeof(a)) == -1) {
            qCritical() << "Error writing to the SIGHUP handler";
            return;
        }
    }

    void SignalHandler::intSignalHandler(int) {
        if (sigintFd[0] < 0)
            return;
        char a = 1;
        if (::write(sigintFd[0], &a, sizeof(a)) == -1) {
            qCritical() << "Error writing to the SIGINT handler";
            return;
        }
    }

    void SignalHandler::termSignalHandler(int) {
        if (sigtermFd[0] < 0)
            return;
        char a = 1;
        if (::write(sigtermFd[0], &a, sizeof(a)) == -1) {
            qCritical() << "Error writing to the SIGTERM handler";
            return;
        }
    }

    void SignalHandler::handleSighup() {
        if (!snhup)
            return;
        snhup->setEnabled(false);

        char a;
        if (::read(sighupFd[1], &a, sizeof(a)) == -1) {
            qCritical() << "Error reading from the socket";
            return;
        }

        qWarning() << "Signal received: SIGHUP";

        emit sighupReceived();

        snhup->setEnabled(true);
    }

    void SignalHandler::handleSigint() {
        // disable notifier
        snint->setEnabled(false);

        // read from socket
        char a;
        if (::read(sigintFd[1], &a, sizeof(a)) == -1) {
            // something went wrong!
            qCritical() << "Error reading from the socket";
            return;
        }

        // log event
        qWarning() << "Signal received: SIGINT";

        // emit signal
        emit sigintReceived();

        // enable notifier
        snint->setEnabled(true);
    }

    void SignalHandler::handleSigterm() {
        // disable notifier
        snterm->setEnabled(false);

        // read from socket
        char a;
        if (::read(sigtermFd[1], &a, sizeof(a)) == -1) {
            // something went wrong!
            qCritical() << "Error reading from the socket";
            return;
        }

        // log event
        qWarning() << "Signal received: SIGTERM";

        // emit signal
        emit sigtermReceived();

        // enable notifier
        snterm->setEnabled(true);
    }

}
