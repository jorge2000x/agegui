import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs
import org.kde.kirigami as Kirigami

// Janela principal. Segue o KDE HIG nos pontos que este app usa:
//   - navegação lateral (GlobalDrawer) com atalhos de teclado padrão (Ctrl+Q, Ctrl+1...);
//   - formulário com seções e rótulos visíveis (Kirigami.FormLayout), não só placeholder;
//   - uma ação primária destacada (highlighted), e o botão de cancelar/limpar separado;
//   - mensagens de estado em Kirigami.InlineMessage, com cor e ícone pelo tipo;
//   - páginas que ainda não existem dizem o que virá, em vez de tela vazia.
//
// Por que tudo em um arquivo: o binário embute só Main.qml (go:embed). Para dividir
// as páginas em arquivos, o embed precisaria incluir *.qml. As páginas ficam como
// Component dentro deste arquivo.
Kirigami.ApplicationWindow {
    id: window
    width: 720
    height: 540
    minimumWidth: 360
    minimumHeight: 420
    visible: true
    title: appName

    // Estado vindo do Go (mapa "bridge"). Se a chave ainda não existir, usa o padrão.
    // "busy" é só leitura aqui: quem muda esse valor é o Go.
    readonly property bool busy: bridge.busy === true
    readonly property string opState: bridge.state ? String(bridge.state) : "idle"
    readonly property string message: bridge.message ? String(bridge.message) : ""

    // Estado compartilhado entre páginas. Nada aqui é senha: a senha só existe
    // dentro da página de criptografia e some quando o usuário sai dela.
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

    // Troca de página. Antes de sair, limpa as senhas da página atual, para que
    // elas não fiquem nos campos depois de o usuário mudar de tela.
    // Não troca nada enquanto o Go trabalha.
    function showPage(component) {
        if (window.busy) return;
        const cur = window.pageStack.currentItem;
        if (cur && cur.clearPasswords) cur.clearPasswords();
        window.formError = "";
        window.pageStack.replace(component);
    }

    // Fechar a janela durante uma operação mataria o trabalho pela metade.
    // Por isso o fechamento é recusado até o Go terminar. Quem fecha vê o aviso.
    // Limite: é uma checagem só do QML. O Go não impede outras entradas (item 2.3).
    onClosing: function (close) {
        if (window.busy) {
            close.accepted = false;
            window.formError = "Aguarde a operação terminar antes de fechar.";
        }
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

    // Menu principal. Atalhos seguem o padrão do KDE (Ctrl+Q para sair, Ctrl+1..3 para
    // as seções). Enquanto o Go trabalha, a navegação fica desligada.
    globalDrawer: Kirigami.GlobalDrawer {
        title: appName
        actions: [
            Kirigami.Action {
                text: "Criptografar e descriptografar"
                icon.name: "document-encrypt"
                shortcut: "Ctrl+1"
                enabled: !window.busy
                onTriggered: window.showPage(encryptPage)
            },
            Kirigami.Action {
                text: "Chaves"
                icon.name: "dialog-password"
                shortcut: "Ctrl+2"
                enabled: !window.busy
                onTriggered: window.showPage(keysPage)
            },
            Kirigami.Action {
                text: "Inspecionar cabeçalho"
                icon.name: "document-properties"
                shortcut: "Ctrl+3"
                enabled: !window.busy
                onTriggered: window.showPage(inspectPage)
            },
            Kirigami.Action {
                separator: true
            },
            Kirigami.Action {
                text: "Sobre"
                icon.name: "help-about"
                enabled: !window.busy
                onTriggered: window.showPage(aboutPage)
            },
            Kirigami.Action {
                text: "Sair"
                icon.name: "application-exit"
                shortcut: "Ctrl+Q"
                onTriggered: window.close()
            }
        ]
    }

    pageStack.initialPage: encryptPage

    // ---------------------------------------------------------------
    // Página: criptografar e descriptografar (a única com funções hoje)
    // ---------------------------------------------------------------
    Component {
        id: encryptPage

        Kirigami.ScrollablePage {
            id: page
            objectName: "encrypt"
            title: "Criptografar e descriptografar"

            // Limpa só as senhas. Os arquivos escolhidos continuam, porque o usuário
            // pode ter voltado de outra página sem querer.
            function clearPasswords() {
                passField.clear();
                confirmField.clear();
            }

            // Limpa tudo: senhas e a escolha de arquivos. Usado pela ação "Limpar campos".
            function clearAll() {
                clearPasswords();
                window.srcSet = false;
                window.dstSet = false;
                window.srcName = "";
                window.dstName = "";
                window.formError = "";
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
                window.formError = "";
                if (window.busy) return;
                if (!window.srcSet || !window.dstSet) {
                    window.formError = "Escolha a origem e o destino.";
                    return;
                }
                if (passField.text.length === 0) {
                    window.formError = "Digite a senha.";
                    return;
                }
                if (window.mode === "encrypt" && passField.text !== confirmField.text) {
                    window.formError = "As senhas não coincidem.";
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
                bridge.op = window.mode;
            }

            // Atalhos de teclado da página. Ctrl+Enter envia, sem precisar ir ao botão.
            Shortcut {
                sequence: "Ctrl+Return"
                enabled: !window.busy
                onActivated: page.run()
            }

            actions.contextualActions: [
                Kirigami.Action {
                    text: "Limpar campos"
                    icon.name: "edit-clear-all"
                    shortcut: "Ctrl+L"
                    enabled: !window.busy
                    onTriggered: page.clearAll()
                }
            ]

            ColumnLayout {
                anchors.horizontalCenter: parent.horizontalCenter
                anchors.top: parent.top
                anchors.topMargin: Kirigami.Units.largeSpacing
                width: Math.min(parent.width - Kirigami.Units.largeSpacing * 2, 560)
                spacing: Kirigami.Units.largeSpacing

                // Rótulos à esquerda, seções com título. Com janela estreita,
                // o FormLayout empilha os rótulos sozinho.
                Kirigami.FormLayout {
                    Layout.fillWidth: true

                    // Modo: criptografar ou descriptografar.
                    ButtonGroup { id: modeGroup }

                    RowLayout {
                        Kirigami.FormData.label: "Operação:"
                        spacing: Kirigami.Units.largeSpacing

                        RadioButton {
                            text: "Criptografar"
                            checked: window.mode === "encrypt"
                            enabled: !window.busy
                            ButtonGroup.group: modeGroup
                            onToggled: { if (checked) window.mode = "encrypt"; }
                        }
                        RadioButton {
                            text: "Descriptografar"
                            checked: window.mode === "decrypt"
                            enabled: !window.busy
                            ButtonGroup.group: modeGroup
                            onToggled: { if (checked) window.mode = "decrypt"; }
                        }
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: "Arquivos"
                    }

                    RowLayout {
                        Kirigami.FormData.label: "Origem:"
                        spacing: Kirigami.Units.smallSpacing

                        Button {
                            text: "Escolher…"
                            icon.name: "document-open"
                            enabled: !window.busy
                            onClicked: srcDialog.open()
                        }
                        Label {
                            Layout.fillWidth: true
                            elide: Text.ElideMiddle
                            text: window.srcSet ? window.srcName : "nenhum arquivo escolhido"
                            opacity: window.srcSet ? 1 : 0.6
                        }
                    }

                    RowLayout {
                        Kirigami.FormData.label: "Destino:"
                        spacing: Kirigami.Units.smallSpacing

                        Button {
                            text: "Escolher…"
                            icon.name: "document-save"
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

                    // Só faz sentido ao criptografar.
                    CheckBox {
                        text: "Saída em armadura ASCII (texto)"
                        enabled: !window.busy
                        visible: window.mode === "encrypt"
                        onToggled: bridge.armored = checked
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: "Senha"
                    }

                    // Enter: ao criptografar, vai para a confirmação. Ao descriptografar, envia direto.
                    Kirigami.PasswordField {
                        id: passField
                        Kirigami.FormData.label: "Senha:"
                        Layout.fillWidth: true
                        enabled: !window.busy
                        onAccepted: {
                            if (window.mode === "encrypt") confirmField.forceActiveFocus();
                            else page.run();
                        }
                    }

                    // Só existe ao criptografar. Enter envia.
                    Kirigami.PasswordField {
                        id: confirmField
                        Kirigami.FormData.label: "Confirme a senha:"
                        Layout.fillWidth: true
                        visible: window.mode === "encrypt"
                        enabled: !window.busy
                        onAccepted: page.run()
                    }
                }

                // Ação primária: destacada. O botão só fica ativo com origem e destino.
                // A senha e a confirmação são checadas em run().
                RowLayout {
                    Layout.fillWidth: true
                    spacing: Kirigami.Units.smallSpacing

                    Button {
                        text: window.mode === "encrypt" ? "Criptografar" : "Descriptografar"
                        icon.name: window.mode === "encrypt" ? "document-encrypt" : "document-decrypt"
                        highlighted: true
                        enabled: !window.busy && window.srcSet && window.dstSet
                        onClicked: page.run()
                    }
                    BusyIndicator {
                        running: window.busy
                        visible: window.busy
                        implicitHeight: Kirigami.Units.iconSizes.medium
                        implicitWidth: implicitHeight
                    }
                }

                // Mensagem de estado: erro do formulário tem prioridade sobre a do Go.
                // Tipo e cor seguem o estado (erro, sucesso ou informação).
                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: text.length > 0
                    text: window.formError !== "" ? window.formError : window.message
                    type: (window.formError !== "" || window.opState === "error")
                          ? Kirigami.MessageType.Error
                          : (window.opState === "ok" ? Kirigami.MessageType.Positive : Kirigami.MessageType.Information)
                }
            }
        }
    }

    // ---------------------------------------------------------------
    // Páginas ainda não implementadas. Cada uma explica o que virá.
    // Os atalhos e as entradas do menu já existem, para o layout não mudar depois.
    // ---------------------------------------------------------------
    Component {
        id: keysPage

        Kirigami.Page {
            objectName: "keys"
            title: "Chaves"

            Kirigami.PlaceholderMessage {
                anchors.centerIn: parent
                width: parent.width - Kirigami.Units.largeSpacing * 2
                icon.name: "dialog-password"
                text: "Chaves ainda não estão disponíveis"
                explanation: "Em breve: gerar um par de chaves X25519 e salvar a identidade em um arquivo."
            }
        }
    }

    Component {
        id: inspectPage

        Kirigami.Page {
            objectName: "inspect"
            title: "Inspecionar cabeçalho"

            Kirigami.PlaceholderMessage {
                anchors.centerIn: parent
                width: parent.width - Kirigami.Units.largeSpacing * 2
                icon.name: "document-properties"
                text: "Inspeção ainda não está disponível"
                explanation: "Em breve: ver o método e os destinatários de um arquivo criptografado, sem pedir a senha."
            }
        }
    }

    Component {
        id: aboutPage

        Kirigami.Page {
            objectName: "about"
            title: "Sobre"

            ColumnLayout {
                anchors.centerIn: parent
                spacing: Kirigami.Units.smallSpacing

                Kirigami.Icon {
                    Layout.alignment: Qt.AlignHCenter
                    source: "document-encrypt"
                    implicitWidth: Kirigami.Units.iconSizes.huge
                    implicitHeight: Kirigami.Units.iconSizes.huge
                }
                Kirigami.Heading {
                    Layout.alignment: Qt.AlignHCenter
                    level: 1
                    text: appName
                }
                Label {
                    Layout.alignment: Qt.AlignHCenter
                    text: "Versão " + appVersion
                }
                Label {
                    Layout.alignment: Qt.AlignHCenter
                    text: goVersion
                    opacity: 0.7
                }
            }
        }
    }
}
