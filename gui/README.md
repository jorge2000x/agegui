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

- `cmd/agegui/main.go`: cria a aplicação Qt, expõe valores ao QML e carrega `Main.qml`.
- `cmd/agegui/bridge.go`: ponte entre a tela (QML) e o Go.
- `cmd/agegui/version.go`: helpers de versão.
- `cmd/agegui/Main.qml`: janela principal.
- `internal/`: pacotes de criptografia, memória protegida e arquivos.
- `tests/`: todos os testes.
- `internal/agecrypt/`: camada fina sobre `filippo.io/age` (criptografia por senha em armadura ASCII), com testes.

## Testes

```sh
go test ./...
```
