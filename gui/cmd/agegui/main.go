// Command agegui é a interface gráfica do age (Qt + QML, via miqt).
package main

import (
	_ "embed"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"

	"github.com/awnumar/memguard"
	qt "github.com/mappu/miqt/qt6"
	"github.com/mappu/miqt/qt6/qml"

	"github.com/jorge2000x/agegui/gui/internal/service"
)

// appVersion é a versão do app. Vai para o Qt e para a tela (rodapé).
const appVersion = "0.1.0-dev"

// main sobe o app. A ordem dos passos importa:
//
//  1. Endurece o processo antes de qualquer senha existir. Se falhar,
//     o app sai com código 1. Não roda sem essa proteção.
//  2. Instala o tratador de SIGINT e SIGTERM. Ele apaga os temporários
//     abertos e encerra. memguard limpa as senhas ao sair.
//  3. Cria a aplicação Qt e o motor QML.
//  4. Cria a ponte (bridge) e expõe os dados para o QML.
//  5. Carrega Main.qml embutido. Se nenhum objeto raiz nascer, sai com erro.
//     Sem essa checagem, o loop do Qt rodaria sem nenhuma janela.
//  6. Entra no loop de eventos do Qt, que fica aberto até fechar a janela.
//
// Por que não usar SetContextProperty direto para os textos? O miqt só aceita
// QObject nele. Por isso os textos vão por SetContextProperty2, dentro de QVariant.
//
// Limite: os caminhos de erro usam memguard.SafeExit, que limpa as senhas antes
// de sair. Ele não executa defer, então br.Close() só roda quando main termina
// normalmente. No caminho de erro do passo 5, ainda não há senha pendente, porque
// o QML não chegou a carregar.
func main() {
	// Limpa as senhas ao sair pelo caminho normal. Saídas com memguard.SafeExit também limpam.
	defer memguard.Purge()

	if err := hardenProcess(); err != nil {
		fmt.Fprintln(os.Stderr, "agegui: falha ao endurecer o processo:", err)
		memguard.SafeExit(1)
	}

	// Testa o travamento de memória antes de qualquer senha. Sem isso, a falha apareceria
	// como pânico no meio de uma operação (ver checkLockedMemory).
	if err := checkLockedMemory(); err != nil {
		fmt.Fprintln(os.Stderr, "agegui: não foi possível travar memória para a senha (verifique o limite com `ulimit -l`):", err)
		memguard.SafeExit(1)
	}

	// Ctrl+C e SIGTERM: remove os temporários e encerra. Ver RemoveActiveTemps.
	memguard.CatchSignal(func(os.Signal) { service.RemoveActiveTemps() }, os.Interrupt, syscall.SIGTERM)

	qt.NewQApplication(os.Args)
	qt.QCoreApplication_SetApplicationName("agegui")
	qt.QCoreApplication_SetApplicationVersion(appVersion)

	engine := qml.NewQQmlApplicationEngine()
	br := newBridge()
	engine.RootContext().SetContextProperty("bridge", br.props.QObject)
	engine.RootContext().SetContextProperty2("appName", qt.NewQVariant14("agegui"))
	engine.RootContext().SetContextProperty2("appVersion", qt.NewQVariant14(appVersion))
	engine.RootContext().SetContextProperty2("goVersion", qt.NewQVariant14("Go "+strings.TrimPrefix(runtime.Version(), "go")))

	engine.LoadData(mainQML)
	if len(engine.RootObjects()) == 0 {
		fmt.Fprintln(os.Stderr, "agegui: não foi possível carregar a interface (Main.qml).")
		memguard.SafeExit(1)
	}

	qt.QApplication_Exec()
}

// mainQML é o Main.qml embutido no binário.
//
// Por que embutir: antes, o binário procurava Main.qml ao lado do executável ou
// no diretório atual. Um Main.qml plantado no lugar errado seria carregado no
// lugar do original. Embutido, o QML vem do próprio binário e não há busca em disco.
// Alternativas: caminho fixo de instalação (exige instalador) ou recurso Qt
// (qrc), que mudaria o build. Não foram feitas.
//
//go:embed Main.qml
var mainQML []byte
