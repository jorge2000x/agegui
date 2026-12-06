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

const appVersion = "0.1.0-dev"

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

// qmlPath procura Main.qml ao lado do executável e, se não existir,
// no diretório atual (útil com `go run` a partir de gui/).
func qmlPath() string {
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "Main.qml")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filepath.Join("cmd", "agegui", "Main.qml") // go run ./cmd/agegui a partir de gui/
}
