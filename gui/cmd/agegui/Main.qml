import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs
import org.kde.kirigami as Kirigami

// Janela principal, seguindo o KDE HIG (Kirigami).
//
// Decisões e por quê:
//   - Três destinos: barra de abas (Kirigami.NavigationTabBar), e não o menu lateral.
//     O HIG recomenda a barra para até cinco destinos. Fica no topo (desktop).
//   - Sobre fica no menu hambúrguer. Sair não fica no menu: o HIG manda usar o atalho
//     padrão (StandardKey.Quit).
//   - Validação antes do envio: o botão fica desabilitado e a mensagem explica o motivo.
//     Erro só depois do clique é o que o HIG chama de evitável.
//   - Cada rótulo aparece uma vez por janela e tem acelerador (&) único. Leitores de
//     tela e o Alt+letra dependem disso.
//   - Mensagens em Kirigami.InlineMessage, com tipo e cor pelo estado. Não é texto solto.
//
// Por que tudo em um arquivo: o binário embute só Main.qml (go:embed). Para dividir
// as páginas, o embed precisaria incluir *.qml. As páginas ficam como Component.
Kirigami.ApplicationWindow {
    id: window
    // Tamanhos em múltiplos de gridUnit, como o HIG pede para elementos de tamanho fixo.
    width: Kirigami.Units.gridUnit * 40
    height: Kirigami.Units.gridUnit * 30
    minimumWidth: Kirigami.Units.gridUnit * 20
    minimumHeight: Kirigami.Units.gridUnit * 24
    visible: true
    // Título da janela = título da página atual, para ser distinto (HIG: título descritivo).
    title: window.pageStack.currentItem ? window.pageStack.currentItem.title : appName

    // Estado vindo do Go (mapa "bridge"). Se a chave ainda não existir, usa o padrão.
    // "busy" é só leitura aqui: quem muda esse valor é o Go.
    readonly property bool busy: bridge.busy === true
    readonly property string opState: bridge.state ? String(bridge.state) : "idle"
    readonly property string message: bridge.message ? String(bridge.message) : ""

    // Estado compartilhado entre páginas. Nada aqui é senha: a senha só existe
    // dentro da página de criptografia e some quando o usuário sai dela.
    property string section: "encrypt" // "encrypt", "keys", "inspect" ou "about"
    property string mode: "encrypt"    // "encrypt" ou "decrypt"
    property bool srcSet: false
    property bool dstSet: false
    property string srcName: ""
    property string dstName: ""
    // Erro de formulário vindo do próprio QML (ex.: Enter com arquivo não escolhido).
    property string formError: ""

    // Opções ficam aqui, e não na página, porque a página é recriada ao trocar de aba.
    // Antes, o checkbox voltava desmarcado enquanto o Go mantinha o valor antigo, e
    // "Sobrescrever" podia sobrescrever sem o usuário ver. Agora o valor vai ao Go sempre
    // que muda, e a tela sempre mostra o valor que o Go tem.
    property bool overwrite: false
    property bool armored: false
    onOverwriteChanged: bridge.overwrite = overwrite
    onArmoredChanged: bridge.armored = armored

    // Só para mostrar o nome do arquivo. O caminho completo vai ao Go por bridge.src e bridge.dst.
    // Se a URL tiver um % inválido, decodeURIComponent lança erro: nesse caso mostramos o texto cru.
    function baseName(u) {
        try {
            return decodeURIComponent(String(u)).split("/").pop();
        } catch (e) {
            return String(u).split("/").pop();
        }
    }

    readonly property var pages: ({
        "encrypt": encryptPage,
        "keys": keysPage,
        "inspect": inspectPage,
        "about": aboutPage
    })

    // Troca de página. Antes de sair, limpa as senhas da página atual, para que
    // elas não fiquem nos campos depois de o usuário mudar de tela.
    // Não troca nada enquanto o Go trabalha.
    function showPage(name) {
        if (window.busy) return;
        if (name === window.section && pageStack.depth > 0) return;
        const cur = window.pageStack.currentItem;
        if (cur && cur.clearPasswords) cur.clearPasswords();
        window.formError = "";
        window.section = name;
        window.pageStack.replace(window.pages[name]);
    }

    // Fechar a janela durante uma operação mataria o trabalho pela metade.
    // Por isso o fechamento é recusado até o Go terminar. A explicação aparece
    // na própria tela, sem diálogo (HIG: evite interromper o usuário).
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

    // Barra de abas para os destinos principais. Os atalhos Ctrl+1..3 são os
    // atalhos das próprias ações (o HIG pede modificador + alfanumérico).
    header: Kirigami.NavigationTabBar {
        actions: [
            Kirigami.Action {
                text: "Arquivos"
                icon.name: "document-encrypt"
                shortcut: "Ctrl+1"
                checked: window.section === "encrypt"
                enabled: !window.busy
                onTriggered: window.showPage("encrypt")
            },
            Kirigami.Action {
                text: "Chaves"
                icon.name: "dialog-password"
                shortcut: "Ctrl+2"
                checked: window.section === "keys"
                enabled: !window.busy
                onTriggered: window.showPage("keys")
            },
            Kirigami.Action {
                text: "Inspecionar"
                icon.name: "document-properties"
                shortcut: "Ctrl+3"
                checked: window.section === "inspect"
                enabled: !window.busy
                onTriggered: window.showPage("inspect")
            }
        ]
    }

    // Menu hambúrguer com ações globais curtas. Não tem Sair: ver Shortcut abaixo.
    globalDrawer: Kirigami.GlobalDrawer {
        isMenu: true
        actions: [
            Kirigami.Action {
                text: "Sobre"
                icon.name: "help-about"
                enabled: !window.busy
                onTriggered: window.showPage("about")
            }
        ]
    }

    // Sair pelo atalho padrão do sistema (Ctrl+Q, ou o que o KDE definir).
    // Passa por closing, então não sai no meio de uma operação.
    Shortcut {
        sequence: StandardKey.Quit
        onActivated: window.close()
    }

    pageStack.initialPage: encryptPage

    // ---------------------------------------------------------------
    // Página: criptografar e descriptografar
    // ---------------------------------------------------------------
    Component {
        id: encryptPage

        Kirigami.ScrollablePage {
            id: page
            objectName: "encrypt"
            title: "Arquivos"

            // Mesmo valor de agecrypt.MinPassphraseLength. Se mudar lá, mude aqui.
            // Alternativa: expor a constante pelo Go. Não feito agora.
            readonly property int minPassphraseLength: 12

            // Comprimento em caracteres (não em unidades UTF-16), como o Go conta.
            readonly property int passLength: Array.from(passField.text).length

            // Erro de validação ao vivo. Ele bloqueia o botão e aparece na tela,
            // antes do clique. O Go valida de novo; esta checagem só evita viagem inútil.
            readonly property string inputError: {
                if (window.mode === "encrypt" && passField.text.length > 0
                        && passLength < minPassphraseLength)
                    return "A senha precisa ter pelo menos " + minPassphraseLength + " caracteres.";
                if (window.mode === "encrypt" && confirmField.text.length > 0
                        && passField.text !== confirmField.text)
                    return "As senhas não coincidem. Confira e digite a confirmação de novo.";
                return "";
            }

            // Só libera o envio quando tudo está certo. Sem isso o botão fica desabilitado.
            readonly property bool canRun: !window.busy
                && window.srcSet && window.dstSet
                && passField.text.length > 0
                && inputError === ""
                && (window.mode === "decrypt" || confirmField.text.length > 0)

            // Limpa só as senhas. Os arquivos escolhidos continuam, porque o usuário
            // pode ter voltado de outra página sem querer.
            // gc() pede ao QML que libere objetos sem referência. Não apaga o texto que
            // já foi copiado, mas encurta o tempo em que essas cópias ficam na memória.
            function clearPasswords() {
                passField.clear();
                confirmField.clear();
                gc();
            }

            // Limpa tudo: senhas e a escolha de arquivos. Usado pela ação "Limpar campos".
            // Não mexe em Sobrescrever e Saída em texto: são preferências, não dados.
            function clearAll() {
                clearPasswords();
                bridge.src = "";
                bridge.dst = "";
                window.srcSet = false;
                window.dstSet = false;
                window.srcName = "";
                window.dstName = "";
                window.formError = "";
            }

            // Envio. Chamado pelo botão, Enter e Ctrl+Enter. Se o formulário não está
            // pronto, explica o que falta, sem entregar nada ao Go.
            //
            // Lê a senha UMA vez, define a operação e entrega ao Go, limpando os campos na mesma função.
            // O Go limpa a chave "pass", protege a senha em memória travada e inicia a operação.
            //
            // Limite: o QML e o Qt guardam cópias da senha que não podemos zerar.
            // Elas estão descritas em SECURITY.md.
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
                if (!canRun) return; // a mensagem de validação já está na tela
                // Define a operação antes da senha; a escrita de "pass" dispara o Go imediatamente.
                bridge.op = window.mode;
                bridge.pass = passField.text;
                passField.clear();
                confirmField.clear();
                gc();
            }

            // Foco inicial no primeiro controle útil (HIG: o foco padrão deve fazer sentido).
            Component.onCompleted: srcButton.forceActiveFocus()

            // Ctrl+Enter envia de qualquer campo da página.
            Shortcut {
                sequence: "Ctrl+Return"
                enabled: page.canRun
                onActivated: page.run()
            }

            // Ação de página (aparece na barra do topo ou no menu de contexto).
            actions: [
                Kirigami.Action {
                    text: "Limpar campos"
                    icon.name: "edit-clear-all"
                    shortcut: "Ctrl+L"
                    enabled: !window.busy
                    onTriggered: page.clearAll()
                }
            ]

            Item {
                implicitHeight: mainCol.implicitHeight + Kirigami.Units.largeSpacing * 2

                ColumnLayout {
                    id: mainCol
                    anchors.horizontalCenter: parent.horizontalCenter
                    anchors.top: parent.top
                    anchors.topMargin: Kirigami.Units.largeSpacing
                    width: Math.min(parent.width - Kirigami.Units.largeSpacing * 2, Kirigami.Units.gridUnit * 32)
                    spacing: Kirigami.Units.largeSpacing

                // Rótulos à esquerda, seções com título. Em janela estreita,
                // o FormLayout empilha os rótulos sozinho.
                Kirigami.FormLayout {
                    Layout.fillWidth: true

                    // Modo. Radio buttons, porque "criptografar" e "descriptografar"
                    // são estados não óbvios entre si (HIG: radio para opções exclusivas).
                    ButtonGroup { id: modeGroup }

                    RowLayout {
                        Kirigami.FormData.label: "Operação:"
                        spacing: Kirigami.Units.largeSpacing

                        RadioButton {
                            text: "&Criptografar"
                            checked: window.mode === "encrypt"
                            enabled: !window.busy
                            ButtonGroup.group: modeGroup
                            onToggled: { if (checked) window.mode = "encrypt"; }
                        }
                        RadioButton {
                            text: "&Descriptografar"
                            checked: window.mode === "decrypt"
                            enabled: !window.busy
                            ButtonGroup.group: modeGroup
                            onToggled: {
                                if (!checked) return;
                                window.mode = "decrypt";
                                // O campo de confirmação some neste modo. Limpa para não
                                // deixar a senha antiga escondida nele.
                                confirmField.clear();
                            }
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
                            id: srcButton
                            text: "Escolher &origem…"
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
                            text: "Escolher des&tino…"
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

                    // Sobrescrever apaga o conteúdo antigo do destino. O HIG pede que
                    // a consequência seja dita antes, por isso o aviso aparece junto.
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing

                        CheckBox {
                            text: "So&brescrever o destino se ele já existir"
                            enabled: !window.busy
                            checked: window.overwrite
                            onToggled: window.overwrite = checked
                        }
                        Kirigami.InlineMessage {
                            Layout.fillWidth: true
                            visible: window.overwrite
                            type: Kirigami.MessageType.Warning
                            text: "O conteúdo atual do destino será substituído."
                        }
                    }

                    // Só faz sentido ao criptografar. Texto em vez de "ASCII": o HIG pede
                    // evitar siglas, e a saída é só texto.
                    CheckBox {
                        text: "&Gerar saída em texto"
                        enabled: !window.busy
                        visible: window.mode === "encrypt"
                        checked: window.armored
                        onToggled: window.armored = checked
                    }

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: "Senha"
                    }

                    // Enter: ao criptografar, vai para a confirmação. Ao descriptografar, envia.
                    Kirigami.PasswordField {
                        id: passField
                        Kirigami.FormData.label: "Senha:"
                        Layout.fillWidth: true
                        // Pede ao teclado virtual e ao corretor para não guardar nem sugerir a senha.
                        inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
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
                        inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                        visible: window.mode === "encrypt"
                        enabled: !window.busy
                        onAccepted: page.run()
                    }
                }

                // Ação primária: destacada. Desabilitada até o formulário estar válido.
                RowLayout {
                    Layout.fillWidth: true
                    spacing: Kirigami.Units.smallSpacing

                    Button {
                        text: window.mode === "encrypt" ? "Criptografar a&rquivo" : "Descriptografar a&rquivo"
                        icon.name: window.mode === "encrypt" ? "document-encrypt" : "document-decrypt"
                        highlighted: true
                        enabled: page.canRun
                        onClicked: page.run()
                    }
                    BusyIndicator {
                        running: window.busy
                        visible: window.busy
                        implicitHeight: Kirigami.Units.iconSizes.medium
                        implicitWidth: implicitHeight
                    }
                }

                // Uma mensagem por vez, por prioridade: validação ao vivo, depois erro do
                // formulário, depois o resultado vindo do Go. Tipo e cor seguem a situação.
                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    visible: text.length > 0
                    text: page.inputError !== ""
                          ? page.inputError
                          : (window.formError !== "" ? window.formError : window.message)
                    type: (page.inputError !== "" || window.formError !== "" || window.opState === "error")
                          ? Kirigami.MessageType.Error
                          : (window.opState === "ok" ? Kirigami.MessageType.Positive : Kirigami.MessageType.Information)
                }
                }
            }
        }
    }

    // ---------------------------------------------------------------
    // Páginas ainda não implementadas. Cada uma diz o que virá (HIG: placeholder
    // com explicação, em vez de tela vazia). Os destinos já existem, então a
    // navegação não muda quando as funções chegarem.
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
            title: "Inspecionar"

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
