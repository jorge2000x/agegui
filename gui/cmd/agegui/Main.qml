import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs
import org.kde.kirigami as Kirigami

// Kirigami em vez de QtQuick Controls puro, por dois motivos:
//   - aparência do KDE;
//   - Kirigami.PasswordField já tem botão de mostrar senha e dicas para
//     teclado (sem sugestão de texto, sem maiúscula automática).
// Alternativa: QtQuick Controls puro. Isso exigiria configurar tudo isso à mão.
Kirigami.ApplicationWindow {
    id: window
    width: 720
    height: 540
    visible: true
    title: appName

    // Estado vindo do Go (mapa "bridge"). Se a chave ainda não existir, usa o padrão.
    // "busy" é só leitura aqui: quem muda esse valor é o Go.
    readonly property bool busy: bridge.busy === true
    readonly property string opState: bridge.state ? String(bridge.state) : "idle"
    readonly property string message: bridge.message ? String(bridge.message) : ""

    // Estado local da tela. Nada aqui é senha.
    property string mode: "encrypt" // "encrypt" ou "decrypt"
    property bool srcSet: false
    property bool dstSet: false
    property string srcName: ""
    property string dstName: ""
    // Erro de formulário, detectado aqui antes de chamar o Go.
    // Tem prioridade sobre a mensagem que vem do Go.
    property string formError: ""

    // Só para mostrar o nome do arquivo. O caminho completo vai ao Go por bridge.src e bridge.dst.
    function baseName(u) {
        return decodeURIComponent(String(u)).split("/").pop();
    }

    // Lê a senha UMA vez, entrega ao Go e limpa os campos na mesma função.
    // O Go move a senha para memória travada e limpa a chave "pass" do mapa.
    //
    // Limite: o QML e o Qt guardam cópias da senha que não podemos zerar.
    // Elas estão descritas em SECURITY.md.
    //
    // Ordem das checagens: ocupado, origem e destino, senha vazia e confirmação.
    // Se uma falhar, a função para antes de entregar a senha. Erro de validação
    // não limpa os campos de senha.
    // A confirmação só é pedida ao criptografar. Erro de digitação ao criptografar
    // é irrecuperável, porque a senha é a única chave. Ao descriptografar, basta a senha.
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
            // Em divergência, limpa só a confirmação para o usuário repetir.
            confirmField.clear();
            return;
        }
        // Entrega a senha ao Go e limpa os campos logo depois.
        bridge.pass = passField.text;
        passField.clear();
        confirmField.clear();
        // Escrever "" antes força o valueChanged mesmo se "op" tiver o mesmo valor.
        bridge.op = "";
        bridge.op = mode;
    }

    // Os diálogos só guardam o caminho escolhido. A validação de verdade fica no Go.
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

            // Escolha entre criptografar e descriptografar. Um botão de ação só, cujo texto muda.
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

            // Enquanto o Go trabalha (busy), os controles abaixo ficam desligados.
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

            // Só aparece ao criptografar.
            CheckBox {
                text: "Saída em armadura ASCII (ao criptografar)"
                enabled: !window.busy
                visible: window.mode === "encrypt"
                onToggled: bridge.armored = checked
            }

            // Enter: ao criptografar, vai para a confirmação. Ao descriptografar, envia direto.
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

            // Só existe ao criptografar. Enter envia.
            Kirigami.PasswordField {
                id: confirmField
                Layout.fillWidth: true
                visible: window.mode === "encrypt"
                placeholderText: "Confirme a senha"
                enabled: !window.busy
                onAccepted: window.run()
            }

            // O botão só fica ativo com origem e destino escolhidos.
            // A senha e a confirmação são checadas em run().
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

            // Mostra o erro do formulário, se houver. Senão, mostra a mensagem do Go.
            // A cor segue o estado: vermelho para erro, verde para sucesso.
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
