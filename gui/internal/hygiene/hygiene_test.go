package hygiene

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Pacotes de produção que manipulam chave ou senha. Testes (_test.go) ficam de fora.
var hygieneDirs = []string{
	"../keys",
	"../keychain",
	"../agecrypt",
	"../service",
	"../../cmd/agegui",
}

// Nomes de variável que carregam segredo. Casamento exato, sem substring: constantes
// como MinPassphraseLength não são segredos e não podem disparar a regra.
var hygieneSensitive = regexp.MustCompile(`(?i)^(pass|password|passphrase|secret|secrets|identity|identities|ids|privatekey|priv)$`)

// hygieneFormatters são as funções que escrevem texto: log, impressão e formatação
// de erro. Se um segredo entrar em qualquer uma delas, o segredo sai do programa.
func hygieneFormatter(pkg, name string) bool {
	if pkg == "log" {
		return true
	}
	if pkg != "fmt" {
		return false
	}
	return strings.HasPrefix(name, "Print") || strings.HasPrefix(name, "Fprint") ||
		strings.HasPrefix(name, "Sprint") || name == "Errorf"
}

type hygieneViolation struct {
	pos    token.Position
	reason string
}

// Vulnerabilidade/regressão: io.ReadAll deixa cópias antigas do conteúdo no heap ao
// crescer (ver keys.LoadIdentities). Impressão ou formatação de variável sensível
// põe o segredo em log, em erro devolvido à GUI ou em saída padrão.
// Mutação que detecta: reintroduzir io.ReadAll, ou um fmt.Errorf(..., pass).
func TestHygieneNoSecretLeakingCalls(t *testing.T) {
	fset := token.NewFileSet()
	var violations []hygieneViolation

	for _, dir := range hygieneDirs {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 0 {
			t.Fatalf("nenhum arquivo em %s: o caminho da varredura está errado", dir)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, file, nil, 0)
			if err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			violations = append(violations, hygieneScan(fset, f)...)
		}
	}

	for _, v := range violations {
		t.Errorf("%s: %s", v.pos, v.reason)
	}
}

func hygieneScan(fset *token.FileSet, f *ast.File) []hygieneViolation {
	var out []hygieneViolation
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkgIdent, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		pkg, name := pkgIdent.Name, sel.Sel.Name

		if pkg == "io" && name == "ReadAll" {
			out = append(out, hygieneViolation{fset.Position(call.Pos()),
				"io.ReadAll: deixa cópias do conteúdo no heap; use buffer protegido de tamanho fixo"})
		}
		if hygieneFormatter(pkg, name) {
			for _, arg := range call.Args {
				ast.Inspect(arg, func(m ast.Node) bool {
					if id, ok := m.(*ast.Ident); ok && hygieneSensitive.MatchString(id.Name) {
						out = append(out, hygieneViolation{fset.Position(id.Pos()),
							fmt.Sprintf("%s.%s recebe a variável sensível %q", pkg, name, id.Name)})
					}
					return true
				})
			}
		}
		return true
	})
	return out
}

// Prova de que a varredura enxerga o que deveria: um código com violações
// conhecidas tem que produzir exatamente essas violações. Sem isso, a varredura
// poderia passar sempre sem ver nada e o teste acima seria vazio.
func TestHygieneScannerDetectsKnownViolations(t *testing.T) {
	src := `package p

import (
	"fmt"
	"io"
	"log"
)

func f(pass []byte, secret string, r io.Reader) {
	_, _ = io.ReadAll(r)
	_ = fmt.Errorf("falhou: %v", pass)
	log.Printf("x %s", secret)
	fmt.Println("ok", MinPassphraseLength)
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := hygieneScan(fset, f)
	// Esperado: io.ReadAll, fmt.Errorf(pass), log.Printf(secret). O fmt.Println com
	// MinPassphraseLength é constante e não pode disparar.
	if len(got) != 3 {
		var lines []string
		for _, v := range got {
			lines = append(lines, v.reason)
		}
		t.Fatalf("esperado 3 violações, veio %d: %s", len(got), strings.Join(lines, " | "))
	}
}
