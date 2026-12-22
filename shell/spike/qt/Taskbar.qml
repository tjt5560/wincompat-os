// SPDX-License-Identifier: MPL-2.0
// ADR-0003 toolkit spike: Qt 6/QML taskbar content. Original look, no third-party assets.
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

Rectangle {
    id: root
    color: Qt.rgba(31/255, 42/255, 58/255, 0.95)
    readonly property color fg: "#eef2f7"
    readonly property color accent: "#5fb3a1"

    GridLayout {
        flow: Spike.vertical ? GridLayout.TopToBottom : GridLayout.LeftToRight
        columns: Spike.vertical ? 1 : -1
        rows: Spike.vertical ? -1 : 1
        anchors.fill: parent
        anchors.leftMargin: 6
        anchors.rightMargin: Spike.vertical ? 6 : 14
        anchors.topMargin: Spike.vertical ? 6 : 0
        anchors.bottomMargin: Spike.vertical ? 14 : 0
        columnSpacing: 4
        rowSpacing: 4
        layoutDirection: Spike.rtl ? Qt.RightToLeft : Qt.LeftToRight

        Button {
            id: startBtn
            Layout.alignment: Qt.AlignVCenter
            Layout.fillWidth: Spike.vertical
            onClicked: Spike.togglePopup()
            Accessible.role: Accessible.Button
            Accessible.name: "Start"
            background: Rectangle { radius: 6; color: root.accent }
            contentItem: Row {
                spacing: 6
                layoutDirection: Spike.rtl ? Qt.RightToLeft : Qt.LeftToRight
                Rectangle { width: 10; height: 10; radius: 2; color: "#10202a"; anchors.verticalCenter: parent.verticalCenter }
                Text { text: "Start"; color: "#10202a"; font.family: "Inter"; font.pixelSize: 14; font.weight: Font.DemiBold }
            }
            leftPadding: 12; rightPadding: 12
        }
        Repeater {
            model: ["Files", "Notes", "Settings"]
            Button {
                Layout.alignment: Qt.AlignVCenter
                Layout.fillWidth: Spike.vertical
                text: modelData
                Accessible.name: modelData
                background: Rectangle { radius: 6; color: hovered ? Qt.rgba(95/255, 179/255, 161/255, 0.25) : "transparent" }
                contentItem: Text { text: parent.text; color: root.fg; font.family: "Inter"; font.pixelSize: 14; horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter }
                leftPadding: 12; rightPadding: 12
            }
        }
        Item { Layout.fillWidth: !Spike.vertical; Layout.fillHeight: Spike.vertical }
        Text {
            text: Spike.clockText
            color: root.fg
            font.family: "Inter"; font.pixelSize: 14
            Accessible.role: Accessible.StaticText
            Accessible.name: "Clock " + text
            Layout.alignment: Spike.vertical ? Qt.AlignHCenter : Qt.AlignVCenter
        }
    }
}
