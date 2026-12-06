// Command agegui é a interface gráfica do age (Qt + QML, via miqt).
package main

import (
	"fmt"
	"os"
	"path/filepath"

	qt "github.com/mappu/miqt/qt6"
	"github.com/mappu/miqt/qt6/qml"

	"github.com/jorge2000x/agegui/gui/internal/secmem"
)

// appVersion é a versão do app. Vai para o Qt e para a tela (rodapé).
const appVersion = "0.1.0-dev"

// main sobe o app. A ordem dos passos importa:
//
//  1. Endurece o processo antes de qualquer senha existir. Se falhar,
//     o app sai com código 1. Não roda sem essa proteção.
//  2. Cria a aplicação Qt e o motor QML.
//  3. Cria a ponte (bridge) e expõe os dados para o QML.
//  4. Carrega Main.qml. Se nenhum objeto raiz nascer, sai com erro.
//     Sem essa checagem, o loop do Qt rodaria sem nenhuma janela.
//  5. Entra no loop de eventos do Qt, que fica aberto até fechar a janela.
//
// Por que não usar SetContextProperty direto para os textos? O miqt só aceita
// QObject nele. Por isso os textos vão por SetContextProperty2, dentro de QVariant.
//
// Limite: os.Exit não executa defer. Então o br.Close() só roda quando main
// termina normalmente. No caminho de erro do passo 4, ainda não há senha
// pendente, porque o QML não chegou a carregar.
func main() {
	// Antes de qualquer senha ser digitada: sem core dumps e sem leitura da
	// memória do processo por outros processos (ver secmem.Harden).
	if err := secmem.Harden(); err != nil {
		fmt.Fprintln(os.Stderr, "agegui: falha ao endurecer o processo:", err)
		os.Exit(1)
	}

	qt.NewQApplication(os.Args)
	qt.QCoreApplication_SetApplicationName("agegui")
	qt.QCoreApplication_SetApplicationVersion(appVersion)

	engine := qml.NewQQmlApplicationEngine()
	br := newBridge()
	defer br.Close()
	engine.RootContext().SetContextProperty("bridge", br.props.QObject)
	engine.RootContext().SetContextProperty2("appName", qt.NewQVariant14("agegui"))
	engine.RootContext().SetContextProperty2("appVersion", qt.NewQVariant14(appVersion))
	engine.RootContext().SetContextProperty2("goVersion", qt.NewQVariant14(fmt.Sprintf("Go %s", goRuntimeVersion())))

	engine.Load(qt.QUrl_FromLocalFile(qmlPath()))
	if len(engine.RootObjects()) == 0 {
		fmt.Fprintln(os.Stderr, "agegui: não foi possível carregar a interface (Main.qml).")
		os.Exit(1)
	}

	qt.QApplication_Exec()
}

// qmlPath devolve o caminho de Main.qml.
//
// Ordem de busca:
//  1. Ao lado do executável. É o caso da distribuição: o binário e o
//     Main.qml ficam juntos.
//  2. Caminho relativo cmd/agegui/Main.qml. Serve para `go run` a partir de gui/.
//
// Limite: o caminho relativo só funciona se o diretório atual for gui/. Em
// outro diretório, a janela não carrega, e a checagem de RootObjects em main
// encerra o app com erro.
//
// Alternativa não usada: go:embed. Ele embutiria o QML no próprio binário e
// dispensaria o arquivo ao lado. Fica como possível melhoria. Não foi feito
// ainda.
func qmlPath() string {
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "Main.qml")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filepath.Join("cmd", "agegui", "Main.qml") // go run ./cmd/agegui a partir de gui/
}
