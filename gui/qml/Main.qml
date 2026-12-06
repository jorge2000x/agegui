import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ApplicationWindow {
    id: window
    width: 720
    height: 480
    visible: true
    title: appName

    header: ToolBar {
        RowLayout {
            anchors.fill: parent
            Label {
                text: appName
                font.bold: true
                Layout.leftMargin: 12
            }
            Item { Layout.fillWidth: true }
            Label {
                text: "v" + appVersion
                opacity: 0.6
                Layout.rightMargin: 12
            }
        }
    }

    ColumnLayout {
        anchors.centerIn: parent
        spacing: 16

        Label {
            Layout.alignment: Qt.AlignHCenter
            text: "Estrutura inicial do agegui"
            font.pixelSize: 20
        }

        Label {
            Layout.alignment: Qt.AlignHCenter
            text: "Interface ainda sem funcionalidades do age."
            opacity: 0.7
        }

        RowLayout {
            Layout.alignment: Qt.AlignHCenter
            spacing: 12

            Button {
                text: "Criptografar"
                enabled: false
            }
            Button {
                text: "Descriptografar"
                enabled: false
            }
        }

        Label {
            Layout.alignment: Qt.AlignHCenter
            text: goVersion
            font.pixelSize: 11
            opacity: 0.5
        }
    }
}
