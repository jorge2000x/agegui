# agegui

Interface gráfica para o [age](https://github.com/FiloSottile/age), escrita em Go com
[miqt](https://github.com/mappu/miqt) (bindings Qt 6) e QML/Qt Quick.

Esta versão é só a estrutura do aplicativo. Os botões ainda estão desabilitados.

## Pré-requisitos (Ubuntu/Debian)

```sh
sudo apt install qt6-base-dev qt6-declarative-dev qml6-module-qtquick-{controls,layouts,window} build-essential golang-go
```

Veja a documentação do miqt para outras distribuições.

## Compilar e executar

```sh
cd gui
go run .
```

A primeira compilação do miqt demora bastante (vários minutos); as seguintes são rápidas.

## Estrutura

- `main.go`: cria a aplicação Qt, expõe valores ao QML e carrega `qml/Main.qml`.
- `version.go`: helpers de versão.
- `qml/Main.qml`: janela principal.
