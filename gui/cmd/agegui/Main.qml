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
// Credencial: a página de Arquivos usa senha OU chaves, nunca os dois. Com chaves,
// a senha não existe nesse fluxo: o QML só envia os destinatários ou a escolha da
// chave privada, e o Go faz o resto.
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

    // Índice (chaves privadas e contatos) enviado pelo Go em JSON. Só chaves
    // públicas e rótulos: nenhum segredo chega ao QML.
    readonly property var keysIndex: {
        try { return JSON.parse(String(bridge.keysJson)); }
        catch (e) { return { "private": [], "contacts": [] }; }
    }
    // Chave pública da chave privada escolhida para descriptografar (vinda do keychain).
    property string selectedPrivatePub: ""

    // Estado compartilhado entre páginas. Nada aqui é senha: a senha só existe
    // dentro da página de criptografia e some quando o usuário sai dela.
    property string section: "encrypt" // "encrypt", "keys", "inspect" ou "about"
    property string mode: "encrypt"    // "encrypt" ou "decrypt"
    property string credential: "pass" // "pass" (senha) ou "keys" (chaves públicas/privadas)
    property bool srcSet: false
    property bool dstSet: false
    property string srcName: ""
    property string dstName: ""
    // Chave privada escolhida para descriptografar com chaves.
    property bool identitySet: false
    property string identityName: ""
    // Arquivo escolhido na página Inspecionar.
    property bool inspectSet: false
    property string inspectName: ""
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

    // Chave privada para descriptografar. Só guarda o caminho; o Go lê o arquivo.
    FileDialog {
        id: identityDialog
        title: "Escolha o arquivo de chave privada"
        fileMode: FileDialog.OpenFile
        onAccepted: {
            bridge.identity = String(selectedFile);
            window.identitySet = true;
            window.identityName = window.baseName(selectedFile);
        }
    }

    // Destino de uma chave nova. Ao confirmar, a geração começa na hora: o usuário
    // já escolheu o tipo e o destino, então não há outra decisão a tomar.
    FileDialog {
        id: keyFileDialog
        title: "Salvar a chave privada como"
        fileMode: FileDialog.SaveFile
        onAccepted: {
            bridge.keyFile = String(selectedFile);
            bridge.run = "keygen";
        }
    }

    // Arquivo a inspecionar. Ao confirmar, a leitura do cabeçalho começa na hora.
    FileDialog {
        id: inspectDialog
        title: "Escolha o arquivo para inspecionar"
        fileMode: FileDialog.OpenFile
        onAccepted: {
            bridge.inspectSrc = String(selectedFile);
            window.inspectSet = true;
            window.inspectName = window.baseName(selectedFile);
            bridge.run = "inspect";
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

            // Erro de validação ao vivo. Só vale para senha: com chaves, quem valida
            // o texto dos destinatários é o Go, ao enviar.
            readonly property string inputError: {
                if (window.credential !== "pass") return "";
                if (window.mode === "encrypt" && passField.text.length > 0
                        && passLength < minPassphraseLength)
                    return "A senha precisa ter pelo menos " + minPassphraseLength + " caracteres.";
                if (window.mode === "encrypt" && confirmField.text.length > 0
                        && passField.text !== confirmField.text)
                    return "As senhas não coincidem. Confira e digite a confirmação de novo.";
                return "";
            }

            // Com chaves, basta ter o que pedir: destinatários para cifrar, ou uma
            // chave privada (arquivo ou chave pública para buscar no keychain).
            readonly property bool keysReady: window.mode === "encrypt"
                ? recipientsArea.text.trim().length > 0
                : (window.identitySet || window.selectedPrivatePub.length > 0)

            // Só libera o envio quando tudo está certo. Sem isso o botão fica desabilitado.
            readonly property bool canRun: !window.busy
                && window.srcSet && window.dstSet
                && (window.credential === "keys"
                    ? keysReady
                    : (passField.text.length > 0
                       && inputError === ""
                       && (window.mode === "decrypt" || confirmField.text.length > 0)))

            // Limpa só as senhas. Os arquivos escolhidos continuam, porque o usuário
            // pode ter voltado de outra página sem querer.
            // gc() pede ao QML que libere objetos sem referência. Não apaga o texto que
            // já foi copiado, mas encurta o tempo em que essas cópias ficam na memória.
            function clearPasswords() {
                passField.clear();
                confirmField.clear();
                gc();
            }

            // Limpa tudo: senhas, destinatários, chaves escolhidas e arquivos. Usado pela
            // ação "Limpar campos". Não mexe em Sobrescrever, Saída em texto nem na
            // credencial: são preferências, não dados.
            function clearAll() {
                clearPasswords();
                recipientsArea.clear();
                keychainCombo.currentIndex = -1;
                window.selectedPrivatePub = "";
                bridge.identity = "";
                window.identitySet = false;
                window.identityName = "";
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
            // Com senha: lê a senha UMA vez, define a operação e entrega ao Go, limpando
            // os campos na mesma função. O Go limpa a chave "pass", protege a senha em
            // memória travada e inicia a operação.
            // Com chaves: envia os destinatários ou a escolha da chave privada e dispara
            // a operação pela chave "run". Nenhuma senha passa por aqui.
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

                if (window.credential === "keys") {
                    if (window.mode === "encrypt") {
                        if (recipientsArea.text.trim().length === 0) {
                            window.formError = "Informe pelo menos um destinatário.";
                            return;
                        }
                        bridge.recipients = recipientsArea.text;
                        bridge.run = "encrypt-keys";
                    } else {
                        const pub = window.selectedPrivatePub;
                        if (window.identitySet && pub.length > 0) {
                            window.formError = "Use o arquivo de chave ou o keychain, não os dois.";
                            return;
                        }
                        if (!window.identitySet && pub.length === 0) {
                            window.formError = "Escolha a chave privada ou informe a chave pública.";
                            return;
                        }
                        if (!window.keysIndex.private.some(function (k) { return k.pub === pub; })) {
                            window.formError = "Essa chave não está mais no keychain. Escolha outra.";
                            return;
                        }
                        bridge.keychainPub = pub;
                        bridge.run = "decrypt-keys";
                    }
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

                    // Credencial: senha ou chaves. Radio, porque são caminhos exclusivos.
                    ButtonGroup { id: credGroup }

                    RowLayout {
                        Kirigami.FormData.label: "Usar:"
                        spacing: Kirigami.Units.largeSpacing

                        RadioButton {
                            text: "&Senha"
                            checked: window.credential === "pass"
                            enabled: !window.busy
                            ButtonGroup.group: credGroup
                            onToggled: { if (checked) window.credential = "pass"; }
                        }
                        RadioButton {
                            text: "&Chaves"
                            checked: window.credential === "keys"
                            enabled: !window.busy
                            ButtonGroup.group: credGroup
                            onToggled: {
                                if (!checked) return;
                                window.credential = "keys";
                                // Senha não tem papel neste modo: limpa para não ficar escondida.
                                passField.clear();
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

                    // ----- Credencial: chaves, ao criptografar -----

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: "Destinatários"
                        visible: window.credential === "keys" && window.mode === "encrypt"
                    }

                    // Importar uma chave pública na hora: ela entra nos contatos e na lista
                    // de destinatários. A validação da chave é feita pelo Go.
                    Button {
                        text: "&Importar chave pública…"
                        icon.name: "list-add"
                        visible: window.credential === "keys" && window.mode === "encrypt"
                        enabled: !window.busy
                        onClicked: publicKeyDialog.open()
                    }

                    Kirigami.PromptDialog {
                        id: publicKeyDialog
                        title: "Importar chave pública"
                        standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel

                        ColumnLayout {
                            spacing: Kirigami.Units.smallSpacing
                            TextField {
                                id: publicLabelField
                                Layout.fillWidth: true
                                maximumLength: 64
                                placeholderText: "Nome (ex.: Maria)"
                            }
                            TextField {
                                id: publicKeyField
                                Layout.fillWidth: true
                                font.family: "monospace"
                                placeholderText: "age1… (chave pública)"
                            }
                        }
                        onAccepted: {
                            const pub = publicKeyField.text.trim();
                            bridge.label = publicLabelField.text.trim();
                            bridge.contactPub = pub;
                            bridge.run = "add-contact";
                            if (pub.startsWith("age1")) {
                                const cur = recipientsArea.text.trim();
                                recipientsArea.text = cur.length > 0 ? cur + "\n" + pub : pub;
                            }
                            publicLabelField.clear();
                            publicKeyField.clear();
                        }
                    }

                    // Contatos: escolher um acrescenta a chave pública dele à lista abaixo.
                    ComboBox {
                        id: contactCombo
                        Kirigami.FormData.label: "Adicionar contato:"
                        Layout.fillWidth: true
                        visible: window.credential === "keys" && window.mode === "encrypt"
                        enabled: !window.busy && window.keysIndex.contacts.length > 0
                        model: window.keysIndex.contacts.map(function (c) { return c.label; })
                        currentIndex: -1
                        onActivated: function (index) {
                            const pub = window.keysIndex.contacts[index].pub;
                            const cur = recipientsArea.text.trim();
                            recipientsArea.text = cur.length > 0 ? cur + "\n" + pub : pub;
                            currentIndex = -1;
                        }
                    }

                    // Chaves públicas (age1… ou age1pq1…). Públicas, então podem ser coladas
                    // sem cuidado especial. O Go valida o texto ao enviar.
                    TextArea {
                        id: recipientsArea
                        Kirigami.FormData.label: "Chaves públicas:"
                        Layout.fillWidth: true
                        implicitHeight: Kirigami.Units.gridUnit * 6
                        visible: window.credential === "keys" && window.mode === "encrypt"
                        enabled: !window.busy
                        placeholderText: "age1pq1… (uma por linha)"
                        wrapMode: TextArea.WrapAnywhere
                        font.family: "monospace"
                    }

                    // ----- Credencial: chave privada, ao descriptografar -----

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: "Chave privada"
                        visible: window.credential === "keys" && window.mode === "decrypt"
                    }

                    RowLayout {
                        Kirigami.FormData.label: "Arquivo de chave:"
                        spacing: Kirigami.Units.smallSpacing
                        visible: window.credential === "keys" && window.mode === "decrypt"

                        Button {
                            text: "Escolher &chave privada…"
                            icon.name: "document-open"
                            enabled: !window.busy
                            onClicked: identityDialog.open()
                        }
                        Label {
                            Layout.fillWidth: true
                            elide: Text.ElideMiddle
                            text: window.identitySet ? window.identityName : "nenhuma chave escolhida"
                            opacity: window.identitySet ? 1 : 0.6
                        }
                    }

                    // Alternativa ao arquivo: uma das chaves privadas guardadas no keychain.
                    // Só a chave pública escolhida vai ao Go; o segredo vem do keychain.
                    ComboBox {
                        id: keychainCombo
                        Kirigami.FormData.label: "Ou chave do keychain:"
                        Layout.fillWidth: true
                        visible: window.credential === "keys" && window.mode === "decrypt"
                        enabled: !window.busy && window.keysIndex.private.length > 0
                        model: window.keysIndex.private.map(function (k) { return k.label; })
                        currentIndex: -1
                        onActivated: function (index) {
                            window.selectedPrivatePub = window.keysIndex.private[index].pub;
                        }
                    }

                    // ----- Credencial: senha -----

                    Kirigami.Separator {
                        Kirigami.FormData.isSection: true
                        Kirigami.FormData.label: "Senha"
                        visible: window.credential === "pass"
                    }

                    // Enter: ao criptografar, vai para a confirmação. Ao descriptografar, envia.
                    Kirigami.PasswordField {
                        id: passField
                        Kirigami.FormData.label: "Senha:"
                        Layout.fillWidth: true
                        // Pede ao teclado virtual e ao corretor para não guardar nem sugerir a senha.
                        inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                        visible: window.credential === "pass"
                        enabled: !window.busy
                        onAccepted: {
                            if (window.mode === "encrypt") confirmField.forceActiveFocus();
                            else page.run();
                        }
                    }

                    // Só existe ao criptografar com senha. Enter envia.
                    Kirigami.PasswordField {
                        id: confirmField
                        Kirigami.FormData.label: "Confirme a senha:"
                        Layout.fillWidth: true
                        inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                        visible: window.credential === "pass" && window.mode === "encrypt"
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
    // Página: chaves. Gerar um par, guardar a privada em arquivo ou no keychain,
    // e mostrar só a pública.
    // ---------------------------------------------------------------
    Component {
        id: keysPage

        Kirigami.Page {
            id: keysPageRoot
            objectName: "keys"
            title: "Chaves"
            padding: 0

            // Área de transferência: a chave pública copiada passa por este campo oculto.
            // Só recebe chaves públicas.
            TextEdit {
                id: clipHelper
                visible: false
            }

            // Chave escolhida no menu de um item, usada pelos diálogos de exportação.
            property string pendingPub: ""
            property string pendingLabel: ""

            function copyKey(pub) {
                clipHelper.text = pub;
                clipHelper.selectAll();
                clipHelper.copy();
            }

            ColumnLayout {
                anchors.fill: parent
                spacing: 0

                Kirigami.InlineMessage {
                    Layout.fillWidth: true
                    Layout.margins: Kirigami.Units.smallSpacing
                    visible: window.message.length > 0
                    text: window.message
                    type: window.opState === "error"
                          ? Kirigami.MessageType.Error
                          : (window.opState === "ok" ? Kirigami.MessageType.Positive : Kirigami.MessageType.Information)
                }

                TabBar {
                    id: keysTabs
                    Layout.fillWidth: true

                    TabButton { text: "Minhas chaves" }
                    TabButton { text: "Contatos" }
                }

                StackLayout {
                    currentIndex: keysTabs.currentIndex
                    Layout.fillWidth: true
                    Layout.fillHeight: true

                    // ----- Minhas chaves privadas (no keychain) -----
                    Item {
                    Kirigami.CardsListView {
                        id: ownList
                        anchors.fill: parent
                        model: window.keysIndex.private

                        header: Kirigami.InlineViewHeader {
                            width: ownList.width
                            text: "Minhas chaves privadas"
                            actions: [
                                Kirigami.Action {
                                    text: "Gerar…"
                                    icon.name: "list-add"
                                    enabled: !window.busy
                                    onTriggered: generateDialog.open()
                                },
                                Kirigami.Action {
                                    text: "Importar…"
                                    icon.name: "document-open"
                                    enabled: !window.busy
                                    onTriggered: importKeyDialog.open()
                                }
                            ]
                        }

                        delegate: Kirigami.AbstractCard {
                            // Item intermediário: um Layout direto em contentItem causa loop de binding.
                            contentItem: Item {
                                implicitHeight: ownRow.implicitHeight
                                RowLayout {
                                    id: ownRow
                                    anchors.left: parent.left
                                    anchors.right: parent.right
                                    spacing: Kirigami.Units.smallSpacing
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 0
                                    Label {
                                        Layout.fillWidth: true
                                        elide: Text.ElideRight
                                        font.bold: true
                                        text: modelData.label
                                    }
                                    Label {
                                        Layout.fillWidth: true
                                        elide: Text.ElideMiddle
                                        font.family: "monospace"
                                        opacity: 0.7
                                        text: modelData.fingerprint
                                    }
                                }
                                ToolButton {
                                    icon.name: "application-menu"
                                    text: "Mais ações"
                                    display: AbstractButton.IconOnly
                                    onClicked: ownMenu.popup()

                                    Menu {
                                        id: ownMenu
                                        MenuItem {
                                            text: "Ver chave pública…"
                                            icon.name: "view-visible"
                                            onTriggered: {
                                                showKeyDialog.shownKey = modelData.pub;
                                                showKeyDialog.open();
                                            }
                                        }
                                        MenuItem {
                                            text: "Copiar chave pública"
                                            icon.name: "edit-copy"
                                            onTriggered: keysPageRoot.copyKey(modelData.pub)
                                        }
                                        MenuItem {
                                            text: "Exportar chave pública…"
                                            icon.name: "document-export"
                                            onTriggered: {
                                                keysPageRoot.pendingPub = modelData.pub;
                                                keysPageRoot.pendingLabel = modelData.label;
                                                exportPubFileDialog.open();
                                            }
                                        }
                                        MenuItem {
                                            text: "Exportar chave privada…"
                                            icon.name: "document-export"
                                            enabled: !window.busy
                                            onTriggered: {
                                                exportConfirmDialog.pendingPub = modelData.pub;
                                                exportConfirmDialog.open();
                                            }
                                        }
                                    }
                                }
                                ToolButton {
                                    icon.name: "edit-delete"
                                    text: "Excluir do keychain"
                                    display: AbstractButton.IconOnly
                                    enabled: !window.busy
                                    onClicked: {
                                        deleteKeyDialog.pendingPub = modelData.pub;
                                        deleteKeyDialog.open();
                                    }
                                }
                            }
                            }
                        }

                    }
                        Kirigami.PlaceholderMessage {
                            // Preso ao topo da aba, logo abaixo do cabeçalho: centralizar não
                            // funcionou, porque a área da aba pode ser maior que a janela.
                            anchors.top: parent.top
                            anchors.topMargin: Kirigami.Units.largeSpacing * 2
                            anchors.horizontalCenter: parent.horizontalCenter
                            width: parent.width - Kirigami.Units.largeSpacing * 2
                            visible: ownList.count === 0
                            icon.name: "dialog-password"
                            text: "Nenhuma chave privada"
                            helpfulAction: Kirigami.Action {
                                text: "Gerar chave"
                                icon.name: "list-add"
                                onTriggered: generateDialog.open()
                            }
                        }
                    }

                    // ----- Contatos: chaves públicas de outras pessoas -----
                    Item {
                    Kirigami.CardsListView {
                        id: contactList
                        anchors.fill: parent
                        // Linhas alternadas: o HIG pede isso quando cada item tem coisas à direita.
                        Kirigami.Theme.useAlternateBackgroundColor: true
                        model: window.keysIndex.contacts

                        header: Kirigami.InlineViewHeader {
                            width: contactList.width
                            text: "Contatos"
                            actions: [
                                Kirigami.Action {
                                    text: "Adicionar…"
                                    icon.name: "list-add"
                                    enabled: !window.busy
                                    onTriggered: addContactDialog.open()
                                },
                                Kirigami.Action {
                                    text: "Importar arquivo…"
                                    icon.name: "document-open"
                                    enabled: !window.busy
                                    onTriggered: importContactsDialog.open()
                                }
                            ]
                        }

                        delegate: Kirigami.AbstractCard {
                            contentItem: Item {
                                implicitHeight: contactRow.implicitHeight
                                RowLayout {
                                    id: contactRow
                                    anchors.left: parent.left
                                    anchors.right: parent.right
                                    spacing: Kirigami.Units.smallSpacing
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 0
                                    Label {
                                        Layout.fillWidth: true
                                        elide: Text.ElideRight
                                        font.bold: true
                                        text: modelData.label
                                    }
                                    Label {
                                        Layout.fillWidth: true
                                        elide: Text.ElideMiddle
                                        font.family: "monospace"
                                        opacity: 0.7
                                        text: modelData.fingerprint
                                    }
                                }
                                ToolButton {
                                    icon.name: "application-menu"
                                    text: "Mais ações"
                                    display: AbstractButton.IconOnly
                                    onClicked: contactMenu.popup()

                                    Menu {
                                        id: contactMenu
                                        MenuItem {
                                            text: "Ver chave pública…"
                                            icon.name: "view-visible"
                                            onTriggered: {
                                                showKeyDialog.shownKey = modelData.pub;
                                                showKeyDialog.open();
                                            }
                                        }
                                        MenuItem {
                                            text: "Copiar chave pública"
                                            icon.name: "edit-copy"
                                            onTriggered: keysPageRoot.copyKey(modelData.pub)
                                        }
                                        MenuItem {
                                            text: "Exportar chave pública…"
                                            icon.name: "document-export"
                                            onTriggered: {
                                                keysPageRoot.pendingPub = modelData.pub;
                                                keysPageRoot.pendingLabel = modelData.label;
                                                exportPubFileDialog.open();
                                            }
                                        }
                                    }
                                }
                                ToolButton {
                                    icon.name: "edit-delete"
                                    text: "Remover contato"
                                    display: AbstractButton.IconOnly
                                    enabled: !window.busy
                                    onClicked: {
                                        bridge.contactPub = modelData.pub;
                                        bridge.run = "remove-contact";
                                    }
                                }
                            }
                            }
                        }

                    }
                        Kirigami.PlaceholderMessage {
                            // Preso ao topo da aba, logo abaixo do cabeçalho: centralizar não
                            // funcionou, porque a área da aba pode ser maior que a janela.
                            anchors.top: parent.top
                            anchors.topMargin: Kirigami.Units.largeSpacing * 2
                            anchors.horizontalCenter: parent.horizontalCenter
                            width: parent.width - Kirigami.Units.largeSpacing * 2
                            visible: contactList.count === 0
                            icon.name: "system-users"
                            text: "Nenhum contato"
                            helpfulAction: Kirigami.Action {
                                text: "Adicionar contato"
                                icon.name: "list-add"
                                onTriggered: addContactDialog.open()
                            }
                        }
                    }

                }
            }

            // ----- Diálogos: entrada de texto e confirmação -----

            Kirigami.PromptDialog {
                id: generateDialog
                title: "Gerar chave privada"
                standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel

                ColumnLayout {
                    spacing: Kirigami.Units.smallSpacing
                    TextField {
                        id: genLabelField
                        Layout.fillWidth: true
                        maximumLength: 64
                        placeholderText: "Rótulo (ex.: Notebook)"
                    }
                    ComboBox {
                        id: genKindBox
                        Layout.fillWidth: true
                        model: ["Híbrida (pós-quântica, recomendada)", "Clássica (compatível com age antigo)"]
                        currentIndex: 0
                    }
                }
                onAccepted: {
                    bridge.kind = genKindBox.currentIndex === 0 ? "hybrid" : "classic";
                    bridge.label = genLabelField.text.trim();
                    bridge.run = "keygen-keychain";
                    genLabelField.clear();
                }
            }

            Kirigami.PromptDialog {
                id: addContactDialog
                title: "Adicionar contato"
                standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel

                ColumnLayout {
                    spacing: Kirigami.Units.smallSpacing
                    TextField {
                        id: contactLabelField
                        Layout.fillWidth: true
                        maximumLength: 64
                        placeholderText: "Nome (ex.: Maria)"
                    }
                    TextField {
                        id: contactPubField
                        Layout.fillWidth: true
                        font.family: "monospace"
                        placeholderText: "age1… (chave pública)"
                    }
                }
                onAccepted: {
                    bridge.label = contactLabelField.text.trim();
                    bridge.contactPub = contactPubField.text.trim();
                    bridge.run = "add-contact";
                    contactLabelField.clear();
                    contactPubField.clear();
                }
            }

            // Chave pública completa, só leitura e com quebra de linha. Não aparece na lista.
            Kirigami.PromptDialog {
                id: showKeyDialog
                property string shownKey: ""
                title: "Chave pública"
                standardButtons: Kirigami.Dialog.Ok

                TextArea {
                    readOnly: true
                    selectByMouse: true
                    wrapMode: TextArea.WrapAnywhere
                    font.family: "monospace"
                    text: showKeyDialog.shownKey
                    implicitWidth: Kirigami.Units.gridUnit * 28
                    implicitHeight: Kirigami.Units.gridUnit * 8
                }
            }

            FileDialog {
                id: exportPubFileDialog
                title: "Salvar a chave pública como"
                fileMode: FileDialog.SaveFile
                onAccepted: {
                    bridge.contactPub = keysPageRoot.pendingPub;
                    bridge.label = keysPageRoot.pendingLabel;
                    bridge.exportFile = String(selectedFile);
                    bridge.run = "export-public";
                }
            }

            FileDialog {
                id: importContactsDialog
                title: "Escolha o arquivo de chaves públicas"
                fileMode: FileDialog.OpenFile
                onAccepted: {
                    bridge.importFile = String(selectedFile);
                    bridge.run = "import-contacts";
                }
            }

            Kirigami.PromptDialog {
                id: exportConfirmDialog
                property string pendingPub: ""
                title: "Exportar chave privada?"
                subtitle: "O arquivo terá a chave privada sem proteção. Quem tiver o arquivo abre tudo que foi cifrado para esta chave. Guarde-o em local seguro."
                standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
                onAccepted: exportFileDialog.open()
            }

            FileDialog {
                id: exportFileDialog
                title: "Salvar a chave privada como"
                fileMode: FileDialog.SaveFile
                onAccepted: {
                    bridge.keychainPub = exportConfirmDialog.pendingPub;
                    bridge.exportFile = String(selectedFile);
                    bridge.run = "export-key";
                    exportConfirmDialog.pendingPub = "";
                }
            }

            Kirigami.PromptDialog {
                id: deleteKeyDialog
                property string pendingPub: ""
                title: "Excluir chave do keychain?"
                subtitle: "Sem a chave privada, os arquivos cifrados para ela não podem ser abertos. Não tem volta."
                standardButtons: Kirigami.Dialog.Ok | Kirigami.Dialog.Cancel
                onAccepted: {
                    bridge.keychainPub = pendingPub;
                    bridge.run = "delete-keychain";
                    pendingPub = "";
                }
            }

            // O nome da chave importada é o nome do arquivo. Ao confirmar, a importação começa.
            FileDialog {
                id: importKeyDialog
                title: "Escolha o arquivo da chave privada"
                fileMode: FileDialog.OpenFile
                onAccepted: {
                    bridge.label = window.baseName(selectedFile);
                    bridge.importFile = String(selectedFile);
                    bridge.run = "import-key";
                }
            }
        }
    }

    // ---------------------------------------------------------------
    // Página: inspecionar. Lê só o cabeçalho; nada é descriptografado.
    // ---------------------------------------------------------------
    Component {
        id: inspectPage

        Kirigami.ScrollablePage {
            id: inspectPageRoot
            objectName: "inspect"
            title: "Inspecionar"

            Item {
                implicitHeight: insCol.implicitHeight + Kirigami.Units.largeSpacing * 2

                ColumnLayout {
                    id: insCol
                    anchors.horizontalCenter: parent.horizontalCenter
                    anchors.top: parent.top
                    anchors.topMargin: Kirigami.Units.largeSpacing
                    width: Math.min(parent.width - Kirigami.Units.largeSpacing * 2, Kirigami.Units.gridUnit * 32)
                    spacing: Kirigami.Units.largeSpacing

                    Kirigami.InlineMessage {
                        Layout.fillWidth: true
                        visible: true
                        type: Kirigami.MessageType.Information
                        text: "Mostra só o tipo e a quantidade de destinatários. A chave pública de cada um não fica gravada no arquivo, então não aparece aqui. Nada é descriptografado."
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing

                        Button {
                            text: "Escolher &arquivo…"
                            icon.name: "document-open"
                            enabled: !window.busy
                            onClicked: inspectDialog.open()
                        }
                        Label {
                            Layout.fillWidth: true
                            elide: Text.ElideMiddle
                            text: window.inspectSet ? window.inspectName : "nenhum arquivo escolhido"
                            opacity: window.inspectSet ? 1 : 0.6
                        }
                        BusyIndicator {
                            running: window.busy
                            visible: window.busy
                            implicitHeight: Kirigami.Units.iconSizes.medium
                            implicitWidth: implicitHeight
                        }
                    }

                    // Resultado: só contagens montadas pelo Go, sem texto vindo do arquivo.
                    Kirigami.Heading {
                        level: 3
                        visible: resultLabel.text.length > 0
                        text: "Destinatários"
                    }
                    Label {
                        id: resultLabel
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        visible: text.length > 0
                        text: bridge.inspectResult ? String(bridge.inspectResult) : ""
                    }

                    Kirigami.InlineMessage {
                        Layout.fillWidth: true
                        visible: window.message.length > 0
                        text: window.message
                        type: window.opState === "error"
                              ? Kirigami.MessageType.Error
                              : (window.opState === "ok" ? Kirigami.MessageType.Positive : Kirigami.MessageType.Information)
                    }
                }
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
