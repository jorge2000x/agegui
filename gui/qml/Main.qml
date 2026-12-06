import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

Kirigami.ApplicationWindow {
    id: window
    width: 720
    height: 480
    visible: true
    title: appName

    pageStack.initialPage: Kirigami.Page {
        title: appName

        ColumnLayout {
            anchors.centerIn: parent
            width: Math.min(parent.width - Kirigami.Units.largeSpacing * 2, 420)
            spacing: Kirigami.Units.largeSpacing

            Kirigami.Heading {
                Layout.alignment: Qt.AlignHCenter
                level: 2
                text: "Estrutura inicial do agegui"
            }

            Label {
                Layout.alignment: Qt.AlignHCenter
                text: "Interface ainda sem funcionalidades do age."
                opacity: 0.7
            }

            // Campo de senha do próprio Kirigami (mascaramento, sem undo, hints sensíveis).
            // Ainda não está ligado ao agecrypt.
            Kirigami.PasswordField {
                Layout.fillWidth: true
                placeholderText: "Senha"
                enabled: false
            }

            RowLayout {
                Layout.alignment: Qt.AlignHCenter
                spacing: Kirigami.Units.smallSpacing

                Button {
                    text: "Criptografar"
                    icon.name: "document-encrypt"
                    enabled: false
                }
                Button {
                    text: "Descriptografar"
                    icon.name: "document-decrypt"
                    enabled: false
                }
            }

            Label {
                Layout.alignment: Qt.AlignHCenter
                text: "Versão " + appVersion + " · " + goVersion
                font.pixelSize: 11
                opacity: 0.5
            }
        }
    }
}
