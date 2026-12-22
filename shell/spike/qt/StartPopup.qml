// SPDX-License-Identifier: MPL-2.0
// ADR-0003 toolkit spike: Qt 6/QML Start popup content with search over 2,000 synthetic items.
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

Rectangle {
    id: root
    color: Qt.rgba(31/255, 42/255, 58/255, 0.95)
    readonly property color fg: "#eef2f7"
    readonly property color accent: "#5fb3a1"
    readonly property var words: ["Aurora", "Basalt", "Cedar", "Delta", "Ember", "Fjord",
        "Garnet", "Harbor", "Indigo", "Juniper", "Kestrel", "Lumen", "Meadow", "Nimbus",
        "Orchard", "Pebble"]
    property var allItems: []
    property var shownItems: []
    property double searchT0: 0
    property int benchFrames: 0
    property double lastFrame: 0

    Component.onCompleted: {
        var a = []
        for (var i = 0; i < 2000; i++)
            a.push("App " + ("0000" + i).slice(-4) + " " + root.words[i % 16])
        allItems = a
        shownItems = a
        searchField.forceActiveFocus()
    }

    function applyFilter(q) {
        searchT0 = Spike.nowNs()
        var query = q.toLowerCase()
        if (query === "") { shownItems = allItems; return }
        var out = []
        for (var i = 0; i < allItems.length; i++)
            if (allItems[i].toLowerCase().indexOf(query) !== -1) out.push(allItems[i])
        shownItems = out
    }

    function onFrame() {
        if (searchT0 > 0) {
            Spike.logLine("SPIKE_SEARCH_FRAME_MS " + ((Spike.nowNs() - searchT0) / 1e6).toFixed(3))
            searchT0 = 0
        }
        if (!Spike.scrollBench) return
        var now = Spike.nowNs()
        if (lastFrame > 0 && benchFrames < 300) {
            Spike.logLine("SPIKE_FRAME_INTERVAL_MS " + ((now - lastFrame) / 1e6).toFixed(3))
            benchFrames++
            if (benchFrames >= 300) Spike.logLine("SPIKE_SCROLL_DONE")
        }
        lastFrame = now
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 10
        spacing: 8
        layoutDirection: Spike.rtl ? Qt.RightToLeft : Qt.LeftToRight
        TextField {
            id: searchField
            Layout.fillWidth: true
            placeholderText: Spike.rtl ? "بحث" : "Search apps"
            Accessible.name: "Search apps"
            color: root.fg
            placeholderTextColor: Qt.rgba(238/255, 242/255, 247/255, 0.6)
            font.family: "Inter"; font.pixelSize: 14
            horizontalAlignment: Spike.rtl ? TextInput.AlignRight : TextInput.AlignLeft
            background: Rectangle { radius: 6; color: Qt.rgba(238/255, 242/255, 247/255, 0.08); border.color: root.accent; border.width: 1 }
            onTextChanged: root.applyFilter(text)
        }
        ListView {
            id: list
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: root.shownItems
            Accessible.role: Accessible.List
            Accessible.name: "Apps"
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
            delegate: Rectangle {
                required property string modelData
                required property int index
                width: ListView.view.width
                height: 27
                radius: 6
                Accessible.role: Accessible.ListItem
                Accessible.name: modelData
                color: index === 0 ? "#3584e4" : (hover.hovered ? Qt.rgba(95/255, 179/255, 161/255, 0.18) : "transparent")
                HoverHandler { id: hover }
                Text {
                    anchors.fill: parent
                    anchors.leftMargin: 8; anchors.rightMargin: 8
                    verticalAlignment: Text.AlignVCenter
                    horizontalAlignment: Spike.rtl ? Text.AlignRight : Text.AlignLeft
                    text: modelData
                    color: root.fg
                    font.family: "Inter"; font.pixelSize: 14
                }
            }
            Timer {
                interval: 16; repeat: true; running: Spike.scrollBench && root.visible
                onTriggered: {
                    var maxY = Math.max(0, list.contentHeight - list.height)
                    list.contentY = list.contentY + 12 > maxY ? 0 : list.contentY + 12
                    root.Window.window.update()
                }
            }
        }
    }
}
