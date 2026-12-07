# agegui

Interface gráfica para o [age](https://github.com/FiloSottile/age), escrita em Go com
[miqt](https://github.com/mappu/miqt) (bindings Qt 6) e QML/Qt Quick. O age é usado
diretamente como biblioteca oficial (`filippo.io/age`); o código-fonte do age não
faz parte deste repo.

Esta versão é só a estrutura do aplicativo. Os botões ainda estão desabilitados.

## Pré-requisitos (Ubuntu/Debian)

```sh
sudo apt install qt6-base-dev qt6-declarative-dev qml6-module-qtquick-{controls,layouts,window} build-essential golang-go
```

Veja a documentação do miqt para outras distribuições.

## Compilar e executar

```sh
cd gui
go run ./cmd/agegui
```

A primeira compilação do miqt demora bastante (vários minutos); as seguintes são rápidas.

## Estrutura

- `cmd/agegui/main.go`: endurece o processo, instala o tratador de sinais, cria a aplicação Qt, expõe valores ao QML e carrega `Main.qml`.
- `cmd/agegui/bridge.go`: ponte entre a tela (QML) e o Go; guarda a senha em memória protegida.
- `cmd/agegui/harden_linux.go` e `harden_other.go`: proteção do processo por sistema operacional.
- `cmd/agegui/version.go`: helpers de versão.
- `cmd/agegui/Main.qml`: janela principal. Vai embutida no binário (`go:embed`).
- `internal/agecrypt/`: camada fina sobre `filippo.io/age` (criptografia por senha, em armadura ASCII ou binária).
- `internal/service/`: operações de arquivo (origem, destino e temporário atômico).
- `tests/`: todos os testes.

Veja `SECURITY.md` para as práticas de segurança aplicadas e as limitações.

## Testes

```sh
go test ./...
```
