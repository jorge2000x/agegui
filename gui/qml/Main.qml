import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs
import org.kde.kirigami as Kirigami

Kirigami.ApplicationWindow {
    id: window
    width: 720
    height: 540
    visible: true
    title: appName

    // Estado vindo do Go (QQmlPropertyMap "bridge").
    readonly property bool busy: bridge.busy === true
    readonly property string opState: bridge.state ? String(bridge.state) : "idle"
    readonly property string message: bridge.message ? String(bridge.message) : ""

    // Estado local da tela (não contém senha).
    property string mode: "encrypt" // "encrypt" ou "decrypt"
    property bool srcSet: false
    property bool dstSet: false
    property string srcName: ""
    property string dstName: ""
    property string formError: ""

    function baseName(u) {
        return decodeURIComponent(String(u)).split("/").pop();
    }

    // Lê a senha UMA vez, entrega ao Go e limpa os campos na mesma função.
    // O Go move a senha para memória travada e limpa a chave "pass" do mapa.
    function run() {
        formError = "";
        if (busy) return;
        if (!srcSet || !dstSet) {
            formError = "Escolha a origem e o destino.";
            return;
        }
        if (passField.text.length === 0) {
            formError = "Digite a senha.";
            return;
        }
        if (mode === "encrypt" && passField.text !== confirmField.text) {
            formError = "As senhas não coincidem.";
            confirmField.clear();
            return;
        }
        bridge.pass = passField.text;
        passField.clear();
        confirmField.clear();
        // Escrever "" antes força o valueChanged mesmo se "op" tiver o mesmo valor.
        bridge.op = "";
        bridge.op = mode;
    }

    FileDialog {
        id: srcDialog
        title: "Escolha o arquivo de origem"
        fileMode: FileDialog.OpenFile
        onAccepted: {
            bridge.src = String(selectedFile);
            window.srcSet = true;
            window.srcName = window.baseName(selectedFile);
        }
    }

    FileDialog {
        id: dstDialog
        title: "Escolha o arquivo de destino"
        fileMode: FileDialog.SaveFile
        onAccepted: {
            bridge.dst = String(selectedFile);
            window.dstSet = true;
            window.dstName = window.baseName(selectedFile);
        }
    }

    pageStack.initialPage: Kirigami.Page {
        title: appName

        ColumnLayout {
            anchors.horizontalCenter: parent.horizontalCenter
            anchors.top: parent.top
            anchors.topMargin: Kirigami.Units.largeSpacing
            width: Math.min(parent.width - Kirigami.Units.largeSpacing * 2, 480)
            spacing: Kirigami.Units.largeSpacing

            Kirigami.Heading {
                Layout.fillWidth: true
                level: 2
                text: "Criptografar ou descriptografar um arquivo"
                wrapMode: Text.WordWrap
            }

            ButtonGroup { id: modeGroup }

            RowLayout {
                Layout.fillWidth: true
                spacing: Kirigami.Units.largeSpacing

                RadioButton {
                    text: "Criptografar"
                    checked: true
                    enabled: !window.busy
                    ButtonGroup.group: modeGroup
                    onToggled: { if (checked) window.mode = "encrypt"; }
                }
                RadioButton {
                    text: "Descriptografar"
                    enabled: !window.busy
                    ButtonGroup.group: modeGroup
                    onToggled: { if (checked) window.mode = "decrypt"; }
                }
            }

            GridLayout {
                Layout.fillWidth: true
                columns: 2
                columnSpacing: Kirigami.Units.largeSpacing
                rowSpacing: Kirigami.Units.smallSpacing

                Button {
                    text: "Origem…"
                    enabled: !window.busy
                    onClicked: srcDialog.open()
                }
                Label {
                    Layout.fillWidth: true
                    elide: Text.ElideMiddle
                    text: window.srcSet ? window.srcName : "nenhum arquivo escolhido"
                    opacity: window.srcSet ? 1 : 0.6
                }

                Button {
                    text: "Destino…"
                    enabled: !window.busy
                    onClicked: dstDialog.open()
                }
                Label {
                    Layout.fillWidth: true
                    elide: Text.ElideMiddle
                    text: window.dstSet ? window.dstName : "nenhum destino escolhido"
                    opacity: window.dstSet ? 1 : 0.6
                }
            }

            CheckBox {
                text: "Sobrescrever o destino se ele já existir"
                enabled: !window.busy
                onToggled: bridge.overwrite = checked
            }

            CheckBox {
                text: "Saída em armadura ASCII (ao criptografar)"
                enabled: !window.busy
                visible: window.mode === "encrypt"
                onToggled: bridge.armored = checked
            }

            Kirigami.PasswordField {
                id: passField
                Layout.fillWidth: true
                placeholderText: "Senha"
                enabled: !window.busy
                onAccepted: {
                    if (window.mode === "encrypt") confirmField.forceActiveFocus();
                    else window.run();
                }
            }

            Kirigami.PasswordField {
                id: confirmField
                Layout.fillWidth: true
                visible: window.mode === "encrypt"
                placeholderText: "Confirme a senha"
                enabled: !window.busy
                onAccepted: window.run()
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: Kirigami.Units.smallSpacing

                Button {
                    text: window.mode === "encrypt" ? "Criptografar" : "Descriptografar"
                    icon.name: window.mode === "encrypt" ? "document-encrypt" : "document-decrypt"
                    enabled: !window.busy && window.srcSet && window.dstSet
                    onClicked: window.run()
                }
                BusyIndicator {
                    running: window.busy
                    visible: window.busy
                    implicitHeight: Kirigami.Units.iconSizes.medium
                    implicitWidth: implicitHeight
                }
            }

            Label {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: window.formError !== "" ? window.formError : window.message
                color: (window.formError !== "" || window.opState === "error")
                       ? Kirigami.Theme.negativeTextColor
                       : (window.opState === "ok" ? Kirigami.Theme.positiveTextColor : Kirigami.Theme.textColor)
            }
        }
    }
}
