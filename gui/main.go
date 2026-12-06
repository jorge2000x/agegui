// Command agegui é a interface gráfica do age, construída com miqt (Qt 6 + QML).
//
// Esta versão é apenas a estrutura do aplicativo: a janela carrega qml/Main.qml
// e expõe informações básicas ao QML pelo contexto. A integração com o age
// ainda não existe.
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

	qt.QApplication_Exec()
}

// qmlPath procura qml/Main.qml ao lado do executável e, se não existir,
// no diretório atual (útil com `go run` a partir de gui/).
func qmlPath() string {
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "qml", "Main.qml")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filepath.Join("qml", "Main.qml")
}
