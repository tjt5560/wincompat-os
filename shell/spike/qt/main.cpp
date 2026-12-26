// SPDX-License-Identifier: MPL-2.0
// ADR-0003 toolkit spike: Qt 6/QML + layer-shell-qt prototype (see ../RUBRIC.md section 1).
// No network access.
//
// Note: declaring the windows as QML Window items with the org.kde.layershell attached
// properties did not give them a layer-shell role on Qt 6.8.2 / layer-shell-qt 6.3.4
// (the wl_surfaces were created but never got a role, and nothing was mapped). The
// windows are therefore created here as QQuickViews and turned into layer surfaces
// with LayerShellQt::Window::get() before they are shown, which works (checked with
// WAYLAND_DEBUG and grim).
#include <QGuiApplication>
#include <QQmlEngine>
#include <QQmlContext>
#include <QQmlComponent>
#include <QQuickView>
#include <QQuickItem>
#include <QQuickWindow>
#include <QQuickStyle>
#include <QObject>
#include <QTimer>
#include <QTime>
#include <QMargins>
#include <LayerShellQt/Shell>
#include <LayerShellQt/Window>
#include <ctime>
#include <cstdio>

static qint64 mono_ns() {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (qint64)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static bool validEnvToken(const QString &s, int maxLen) {
    if (s.isEmpty() || s.size() > maxLen) return false;
    for (const QChar ch : s) {
        const ushort u = ch.unicode();
        if (u < 0x20 || u == 0x7F) return false;
    }
    return true;
}

static QString sanitizeLogLine(const QString &s) {
    QString out;
    out.reserve(s.size());
    for (const QChar ch : s) {
        const ushort u = ch.unicode();
        out.append((u < 0x20 || u == 0x7F) ? QChar(' ') : ch);
    }
    return out;
}

class Spike : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool rtl READ rtl CONSTANT)
    Q_PROPERTY(bool vertical READ vertical CONSTANT)
    Q_PROPERTY(bool openAtStart READ openAtStart CONSTANT)
    Q_PROPERTY(bool scrollBench READ scrollBench CONSTANT)
    Q_PROPERTY(QString clockText READ clockText NOTIFY clockChanged)
public:
    explicit Spike(QObject *p = nullptr) : QObject(p) {
        rtl_ = qEnvironmentVariableIsSet("WCOS_SPIKE_RTL");
        open_ = qEnvironmentVariableIsSet("WCOS_SPIKE_OPEN");
        scroll_ = qEnvironmentVariableIsSet("WCOS_SPIKE_SCROLL");
        const QString rawFixed = qEnvironmentVariable("WCOS_SPIKE_TIME");
        if (validEnvToken(rawFixed, 32)) fixed_ = rawFixed;
        edge_ = qEnvironmentVariable("WCOS_SPIKE_EDGE");
        if (fixed_.isEmpty()) {
            auto *t = new QTimer(this);
            connect(t, &QTimer::timeout, this, &Spike::clockChanged);
            t->start(30000);
        }
    }
    bool rtl() const { return rtl_; }
    // WCOS_SPIKE_EDGE: which screen edge the taskbar sits on (gate G6).
    bool vertical() const { return edge_ == "left" || edge_ == "right"; }
    LayerShellQt::Window::Anchor edge() const {
        using LW = LayerShellQt::Window;
        return edge_ == "top" ? LW::AnchorTop : edge_ == "left" ? LW::AnchorLeft
             : edge_ == "right" ? LW::AnchorRight : LW::AnchorBottom;
    }
    bool openAtStart() const { return open_; }
    bool scrollBench() const { return scroll_; }
    QString clockText() const {
        if (!fixed_.isEmpty()) return fixed_;
        return QTime::currentTime().toString("HH:mm");
    }
    Q_INVOKABLE qint64 nowNs() const { return mono_ns(); }
    Q_INVOKABLE void ready() {
        if (ready_) return;
        ready_ = true;
        printf("SPIKE_READY %lld\n", (long long)mono_ns());
        fflush(stdout);
    }
    Q_INVOKABLE void logLine(const QString &s) {
        const QString safe = sanitizeLogLine(s);
        printf("%s\n", qPrintable(safe));
        fflush(stdout);
    }
    Q_INVOKABLE void togglePopup() { if (popup_) popup_->setVisible(!popup_->isVisible()); }
    QQuickView *popup_ = nullptr;
signals:
    void clockChanged();
private:
    bool rtl_ = false, open_ = false, scroll_ = false, ready_ = false;
    QString fixed_, edge_;
};

static QQuickItem *loadContent(QQmlEngine *engine, const char *url) {
    QQmlComponent c(engine, QUrl(QString::fromLatin1(url)));
    if (c.isError()) { fprintf(stderr, "%s\n", qPrintable(c.errorString())); return nullptr; }
    return qobject_cast<QQuickItem *>(c.create());
}

int main(int argc, char **argv) {
    if (argc <= 0 || !argv) {
        fprintf(stderr, "spike-qt: invalid argv\n");
        return 2;
    }
    const QString edgeEnv = qEnvironmentVariable("WCOS_SPIKE_EDGE");
    if (!edgeEnv.isEmpty()) {
        if (!validEnvToken(edgeEnv, 16)) {
            fprintf(stderr, "spike-qt: invalid WCOS_SPIKE_EDGE\n");
            return 2;
        }
        if (edgeEnv != "bottom" && edgeEnv != "top" && edgeEnv != "left" && edgeEnv != "right") {
            fprintf(stderr, "spike-qt: unknown WCOS_SPIKE_EDGE\n");
            return 2;
        }
    }
    LayerShellQt::Shell::useLayerShell();
    QQuickWindow::setDefaultAlphaBuffer(true);
    QQuickStyle::setStyle("Basic");
    QGuiApplication app(argc, argv);
    Spike spike;
    QQmlEngine engine;
    engine.rootContext()->setContextProperty("Spike", &spike);
    QObject::connect(&engine, &QQmlEngine::warnings, [](const QList<QQmlError> &w) {
        for (const auto &e : w) fprintf(stderr, "QMLWARN %s\n", qPrintable(e.toString()));
    });

    using LW = LayerShellQt::Window;
    QQuickView bar;
    bar.setColor(Qt::transparent);
    bar.setResizeMode(QQuickView::SizeRootObjectToView);
    const int thickness = spike.vertical() ? 160 : 48;
    bar.resize(spike.vertical() ? thickness : 1280, spike.vertical() ? 800 : thickness);
    auto *lb = LW::get(&bar);
    if (!lb) return 1;
    lb->setLayer(LW::LayerTop);
    lb->setScope("wcos-spike-taskbar");
    lb->setKeyboardInteractivity(LW::KeyboardInteractivityOnDemand);
    lb->setAnchors(spike.vertical() ? (LW::Anchors(LW::AnchorTop) | LW::AnchorBottom | spike.edge())
                                    : (LW::Anchors(LW::AnchorLeft) | LW::AnchorRight | spike.edge()));
    lb->setExclusiveZone(thickness);
    QQuickItem *barContent = loadContent(&engine, "qrc:/spike/Taskbar.qml");
    if (!barContent) return 1;
    barContent->setParentItem(bar.contentItem());
    barContent->setSize(QSizeF(bar.width(), bar.height()));
    QObject::connect(&bar, &QQuickWindow::widthChanged, barContent, [&bar, barContent]() { barContent->setSize(QSizeF(bar.width(), bar.height())); });
    QObject::connect(&bar, &QQuickWindow::heightChanged, barContent, [&bar, barContent]() { barContent->setSize(QSizeF(bar.width(), bar.height())); });
    QObject::connect(&bar, &QQuickWindow::frameSwapped, &spike, &Spike::ready);

    QQuickView popup;
    spike.popup_ = &popup;
    popup.setColor(Qt::transparent);
    popup.setResizeMode(QQuickView::SizeRootObjectToView);
    popup.resize(420, 560);
    auto *lp = LW::get(&popup);
    if (!lp) return 1;
    lp->setLayer(LW::LayerTop);
    lp->setScope("wcos-spike-start");
    lp->setKeyboardInteractivity(LW::KeyboardInteractivityOnDemand);
    // Next to the bar, at the end where Start is. Margins only apply on anchored edges.
    lp->setAnchors(LW::Anchors(spike.edge()) |
                   (spike.vertical() ? LW::AnchorTop : spike.rtl() ? LW::AnchorRight : LW::AnchorLeft));
    lp->setMargins(QMargins(6, 6, 6, 6));
    QQuickItem *popupContent = loadContent(&engine, "qrc:/spike/StartPopup.qml");
    if (!popupContent) return 1;
    popupContent->setParentItem(popup.contentItem());
    popupContent->setSize(QSizeF(popup.width(), popup.height()));
    QObject::connect(&popup, &QQuickWindow::frameSwapped, popupContent, [popupContent]() {
        QMetaObject::invokeMethod(popupContent, "onFrame");
    });

    bar.show();
    if (spike.openAtStart()) popup.show();
    return app.exec();
}
#include "main.moc"
