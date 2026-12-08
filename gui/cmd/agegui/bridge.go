package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/awnumar/memguard"
	qt "github.com/mappu/miqt/qt6"
	"github.com/mappu/miqt/qt6/mainthread"
	"github.com/mappu/miqt/qt6/qml"

	"github.com/jorge2000x/agegui/gui/internal/agecrypt"
	"github.com/jorge2000x/agegui/gui/internal/keychain"
	"github.com/jorge2000x/agegui/gui/internal/keys"
	"github.com/jorge2000x/agegui/gui/internal/keystore"
	"github.com/jorge2000x/agegui/gui/internal/service"
)

// Chaves do QQmlPropertyMap "bridge", usadas pelo QML e pelo Go.
//
// Quem escreve o quê:
//   - QML escreve: src, dst, overwrite, armored, op, pass, run e os campos de chaves.
//   - Go escreve: busy, state, message e as saídas (publicKey, inspectResult).
//
// Dois caminhos de disparo:
//   - pass: a senha chega numa única escrita. O Go limpa a chave, protege a senha
//     em memória travada e inicia a operação com senha (encrypt/decrypt).
//   - run: o QML escreve o nome de uma operação de chaves (sem senha). O Go lê os
//     demais campos, limpa "run" e inicia a operação.
const (
	// Fluxo com senha (já existia).
	keySrc       = "src"
	keyDst       = "dst"
	keyOverwrite = "overwrite"
	keyArmored   = "armored"
	keyPass      = "pass"
	keyOp        = "op"

	// Estado de volta para a tela.
	keyBusy    = "busy"
	keyState   = "state"
	keyMessage = "message"

	// Disparo das operações de chaves.
	keyRun = "run"

	// Entradas do fluxo de chaves. Não são segredos: destinatários e chaves
	// públicas podem ser mostrados. O caminho da chave privada também não é segredo.
	keyRecipients  = "recipients"  // texto com chaves públicas, uma por linha
	keyIdentity    = "identity"    // URL do arquivo de chave privada
	keyKeychainPub = "keychainPub" // chave pública usada para buscar no keychain
	keyKind        = "kind"        // "hybrid" ou "classic"
	keyKeyFile     = "keyFile"     // URL do destino ao gerar chave em arquivo
	keyInspectSrc  = "inspectSrc"  // URL do arquivo a inspecionar
	keyLabel       = "label"       // rótulo digitado para uma chave ou contato
	keyContactPub  = "contactPub"  // chave pública de contato a adicionar ou remover
	keyImportFile  = "importFile"  // URL do arquivo de chave privada a importar
	keyExportFile  = "exportFile"  // URL do arquivo onde a chave privada exportada será gravada

	// Saídas para a tela.
	keyPublicKey     = "publicKey"     // chave pública gerada (pode ser mostrada)
	keyInspectResult = "inspectResult" // resumo do cabeçalho (só contagens)
	keyKeysJSON      = "keysJson"      // índice JSON: chaves privadas e contatos (sem segredos)
)

// errNotLocal é devolvido para URLs que não apontam para arquivo local.
var errNotLocal = errors.New("apenas arquivos locais são suportados")

// errKeyFileExists: o destino de uma chave nova já existe. Mensagem própria,
// porque a dica de "Sobrescrever" não se aplica a chaves (não sobrescrevemos).
var errKeyFileExists = errors.New("o arquivo já existe; escolha outro nome para a chave")

// errImportCount: o arquivo importado não tem exatamente uma chave privada.
var errImportCount = errors.New("o arquivo precisa ter exatamente uma chave privada")

// errNoStore: o índice de chaves não pôde ser aberto (pasta de configuração).
var errNoStore = errors.New("não consegui abrir o índice de chaves (pasta de configuração)")

// bridge liga a tela QML ao código Go.
//
// Por que QQmlPropertyMap? O miqt não expõe métodos Go que o QML possa chamar
// (o equivalente ao Q_INVOKABLE do Qt). Alternativas consideradas:
//   - Shim em C++: rejeitado, porque complica o build.
//   - Sinais diretos: não atendem do jeito necessário.
//
// O mapa é o canal mais simples. O QML escreve uma chave e o Go reage em
// OnValueChanged.
//
// Campos:
//   - props: o mapa que o QML enxerga como "bridge".
//   - busy: true enquanto uma operação roda em goroutine. Só é lido e escrito na
//     thread principal do Qt, então não precisa de trava. Impede duas operações
//     ao mesmo tempo, mesmo se o QML for burlado.
type bridge struct {
	props *qml.QQmlPropertyMap
	busy  bool
	store *keystore.Store // índice das chaves do usuário e dos contatos; nil se não abriu
}

// newBridge cria a ponte e publica o estado inicial.
//
// Define todas as chaves desde o começo, para que os bindings do QML tenham um
// valor antes da primeira escrita. Liga onValueChanged: a partir daqui, cada
// escrita do QML chega ao Go.
//
// Por que "hybrid" como tipo padrão: decisão do projeto. Ver keys.Hybrid.
func newBridge() *bridge {
	b := &bridge{props: qml.NewQQmlPropertyMap(), store: openStore()}
	b.setStatus(false, "idle", "")
	b.props.Insert(keyLabel, qt.NewQVariant14(""))
	b.props.Insert(keyContactPub, qt.NewQVariant14(""))
	b.props.Insert(keyImportFile, qt.NewQVariant14(""))
	b.props.Insert(keyOp, qt.NewQVariant14("encrypt"))
	b.props.Insert(keyOverwrite, qt.NewQVariant8(false))
	b.props.Insert(keyArmored, qt.NewQVariant8(false))
	b.props.Insert(keyRun, qt.NewQVariant14(""))
	b.props.Insert(keyKind, qt.NewQVariant14("hybrid"))
	b.props.Insert(keyRecipients, qt.NewQVariant14(""))
	b.props.Insert(keyIdentity, qt.NewQVariant14(""))
	b.props.Insert(keyKeychainPub, qt.NewQVariant14(""))
	b.props.Insert(keyKeyFile, qt.NewQVariant14(""))
	b.props.Insert(keyInspectSrc, qt.NewQVariant14(""))
	b.props.Insert(keyPublicKey, qt.NewQVariant14(""))
	b.props.Insert(keyInspectResult, qt.NewQVariant14(""))
	b.publishKeys()
	b.props.OnValueChanged(b.onValueChanged)
	return b
}

// setStatus publica o estado para o QML (busy, state e message).
//
// Só pode rodar na thread principal do Qt, porque mexe em objetos Qt.
func (b *bridge) setStatus(busy bool, state, message string) {
	b.props.Insert(keyBusy, qt.NewQVariant8(busy))
	b.props.Insert(keyState, qt.NewQVariant14(state))
	b.props.Insert(keyMessage, qt.NewQVariant14(message))
}

// onValueChanged roda na thread principal do Qt, sempre que o QML escreve uma chave.
//
// Duas chaves disparam ação: "pass" (operação com senha) e "run" (operação de
// chaves). As demais são só lidas quando a operação começa.
//
// Por que um valor vazio é ignorado: quando o próprio Go zera "pass" ou "run",
// o Qt chama esta função de novo com "". Sem essa checagem, a ação recomeçaria.
func (b *bridge) onValueChanged(key string, value *qt.QVariant) {
	switch key {
	case keyPass:
		// Uma única leitura: cada ToString cria uma cópia que não podemos zerar.
		s := value.ToString()
		if s == "" {
			return // limpeza feita por nós mesmos; não reentrar
		}
		b.handlePassphrase(s)
	case keyRun:
		op := value.ToString()
		if op == "" {
			return // limpeza feita por nós mesmos; não reentrar
		}
		// Zera antes de agir, como faz com a senha: a operação não fica pendente.
		b.props.Insert(keyRun, qt.NewQVariant14(""))
		b.startKeyOperation(op)
	}
}

// handlePassphrase limpa a chave "pass", protege a senha em memória travada e
// inicia a operação imediatamente.
//
// A chave é limpa primeiro, antes de qualquer outra coisa. Se já houver outra
// operação em andamento (b.busy), a senha é descartada sem ser guardada.
//
// Limite: a string s não é zerada. O coletor de lixo do Go pode deixá-la na
// memória por algum tempo. Essa é uma cópia que o Go não controla. A única
// cópia que o Go controla é a do memguard.
func (b *bridge) handlePassphrase(s string) {
	// Limpa a cópia do QML/mapa antes de qualquer outra coisa.
	b.props.Insert(keyPass, qt.NewQVariant14(""))

	if b.busy {
		b.setStatus(true, "working", "Aguarde a operação atual terminar.")
		return
	}

	pass, err := protectPassphrase([]byte(s))
	if err != nil {
		b.setStatus(false, "error", "Não foi possível proteger a senha na memória.")
		return
	}
	b.startOperation(pass)
}

// startOperation começa a criptografia ou a descriptografia com senha.
//
// A senha já chega protegida (memguard.LockedBuffer) e é destruída em todos os
// caminhos: erro de validação, ou fim do trabalho dentro de runAsync.
//
// Por que runAsync: a operação pode demorar, e rodá-la na thread do Qt travaria
// a janela. runAsync é o único caminho assíncrono do bridge, então o padrão de
// goroutine e mainthread.Wait fica em um lugar só.
func (b *bridge) startOperation(pass *memguard.LockedBuffer) {
	if pass == nil {
		b.setStatus(false, "error", "Digite a senha antes de continuar.")
		return
	}
	op := b.props.Value(keyOp).ToString()
	if op != "encrypt" && op != "decrypt" {
		pass.Destroy()
		b.setStatus(false, "error", "Operação desconhecida.")
		return
	}

	src, dst, opts, msg := b.readFilePaths()
	if msg != "" {
		pass.Destroy()
		b.setStatus(false, "error", msg)
		return
	}

	// O trabalho roda por runAsync: goroutine fora do Qt, resultado de volta na
	// thread principal. A senha é destruída dentro do trabalho, antes de o
	// resultado voltar, então ela nunca sobrevive à operação.
	b.runAsync(func() (outcome, error) {
		defer pass.Destroy()
		if op == "encrypt" {
			if err := service.EncryptFile(src, dst, pass, opts); err != nil {
				return outcome{}, err
			}
			return outcome{msg: "Criptografado: " + filepath.Base(dst)}, nil
		}
		if err := service.DecryptFile(src, dst, pass, opts); err != nil {
			return outcome{}, err
		}
		return outcome{msg: "Descriptografado: " + filepath.Base(dst)}, nil
	})
}

// outcome é o resultado de uma operação de chaves, levado de volta à thread do Qt.
//
// Regra: nenhum campo carrega segredo. publicKey é pública e inspect é só um
// resumo com contagens.
type outcome struct {
	msg       string // mensagem para a tela
	publicKey string // chave pública gerada, se a operação gerou uma
	inspect   string // resumo do cabeçalho, se a operação inspecionou um arquivo
}

// startKeyOperation despacha as operações do fluxo de chaves (sem senha).
//
// Recusa começar se outra operação estiver em andamento, para não haver duas
// gravações ou leituras de chave ao mesmo tempo.
func (b *bridge) startKeyOperation(op string) {
	if b.busy {
		b.setStatus(true, "working", "Aguarde a operação atual terminar.")
		return
	}
	switch op {
	case "keygen":
		b.keygen(false)
	case "keygen-keychain":
		b.keygen(true)
	case "encrypt-keys":
		b.encryptKeys()
	case "decrypt-keys":
		b.decryptKeys()
	case "delete-keychain":
		b.deleteKeychain()
	case "import-key":
		b.importKey()
	case "export-key":
		b.exportKey()
	case "import-contacts":
		b.importContacts()
	case "export-public":
		b.exportPublic()
	case "add-contact":
		b.contactChange(true)
	case "remove-contact":
		b.contactChange(false)
	case "inspect":
		b.inspect()
	default:
		b.setStatus(false, "error", "Operação desconhecida.")
	}
}

// runAsync executa work fora da thread do Qt e mostra o resultado na thread
// principal, no mesmo padrão de startOperation.
//
// Regras: work não pode tocar em objetos Qt. Ele devolve só o outcome (que não
// tem segredo) ou um erro. A tela recebe o resultado pela thread principal.
//
// Por que tudo passa por aqui: keychain.Save/Load chamam o secret-tool, que pode
// abrir uma janela de desbloqueio e demorar. Não podemos travar a janela.
func (b *bridge) runAsync(work func() (outcome, error)) {
	b.busy = true
	b.setStatus(true, "working", "Processando…")
	go func() {
		o, err := work()
		mainthread.Wait(func() {
			b.busy = false
			// O índice pode ter mudado mesmo quando a operação falhou no meio
			// (chave guardada, mas registro falhou). Por isso sempre relê.
			b.publishKeys()
			if err != nil {
				b.setStatus(false, "error", describe(err))
				return
			}
			if o.publicKey != "" {
				b.props.Insert(keyPublicKey, qt.NewQVariant14(o.publicKey))
			}
			b.props.Insert(keyInspectResult, qt.NewQVariant14(o.inspect))
			b.setStatus(false, "ok", o.msg)
		})
	}()
}

// readFilePaths lê origem, destino e opções do mapa. Devolve uma mensagem pronta
// para a tela quando algo falta; vazia quando tudo está certo.
//
// Centraliza a leitura para que todas as operações validem os caminhos do mesmo
// jeito, sem repetir as checagens de toLocalPath.
func (b *bridge) readFilePaths() (src, dst string, opts service.Options, msg string) {
	s, err := toLocalPath(b.props.Value(keySrc).ToString())
	if err != nil || s == "" {
		return "", "", opts, pathMessage(err, "Escolha o arquivo de origem.")
	}
	d, err := toLocalPath(b.props.Value(keyDst).ToString())
	if err != nil || d == "" {
		return "", "", opts, pathMessage(err, "Escolha o arquivo de destino.")
	}
	opts = service.Options{
		Overwrite: b.props.Value(keyOverwrite).ToBool(),
		Armored:   b.props.Value(keyArmored).ToBool(),
	}
	return s, d, opts, ""
}

// keygen gera um par de chaves e o guarda no arquivo keyFile ou no keychain.
//
// Por que a chave privada não volta para a tela: só a pública (publicKey) é
// devolvida. A privada fica no arquivo (0600) ou no keychain.
//
// Alternativa rejeitada: mostrar a chave privada para copiar. Ela ficaria na
// memória do Qt e na área de transferência, sem proteção.
func (b *bridge) keygen(toKeychain bool) {
	kind, err := parseKind(b.props.Value(keyKind).ToString())
	if err != nil {
		b.setStatus(false, "error", "Escolha o tipo de chave.")
		return
	}
	label := keystore.Clean(b.props.Value(keyLabel).ToString())
	var dst string
	if !toKeychain {
		dst, err = toLocalPath(b.props.Value(keyKeyFile).ToString())
		if err != nil || dst == "" {
			b.setStatus(false, "error", pathMessage(err, "Escolha onde salvar a chave."))
			return
		}
	}

	b.runAsync(func() (outcome, error) {
		pub, file, err := keys.Generate(kind)
		if err != nil {
			return outcome{}, err
		}
		defer file.Destroy()

		if toKeychain {
			ctx, cancel := keychainContext()
			defer cancel()
			if err := keychain.Save(ctx, pub, file.Bytes()); err != nil {
				return outcome{}, err
			}
			if b.store == nil {
				return outcome{}, errNoStore
			}
			if err := b.store.AddPrivate(pub, label); err != nil {
				return outcome{}, err
			}
			return outcome{
				msg:       "Chave criada e guardada no keychain do sistema.",
				publicKey: pub,
			}, nil
		}

		if err := keys.WriteFile(dst, file); err != nil {
			if errors.Is(err, service.ErrExists) {
				return outcome{}, errKeyFileExists
			}
			return outcome{}, err
		}
		return outcome{
			msg:       "Chave criada: " + filepath.Base(dst) + ". Guarde esse arquivo em local seguro.",
			publicKey: pub,
		}, nil
	})
}

// encryptKeys cifra o arquivo para as chaves públicas informadas.
//
// Como funciona: o texto dos destinatários é validado aqui, na thread principal
// (é rápido e não é segredo). Se algo estiver errado, a tela mostra a causa e
// nada é lido do disco. Se estiver certo, a cifra roda em goroutine.
//
// Atenção ao classic: chaves X25519 (age1…) não são pós-quânticas. A mensagem de
// sucesso avisa quantas são, para o usuário decidir.
func (b *bridge) encryptKeys() {
	src, dst, opts, msg := b.readFilePaths()
	if msg != "" {
		b.setStatus(false, "error", msg)
		return
	}
	rs, classic, err := agecrypt.ParseRecipientsText(b.props.Value(keyRecipients).ToString())
	if err != nil {
		b.setStatus(false, "error", describe(err))
		return
	}

	b.runAsync(func() (outcome, error) {
		if err := service.EncryptFileTo(src, dst, rs, opts); err != nil {
			return outcome{}, err
		}
		m := "Criptografado: " + filepath.Base(dst)
		if classic > 0 {
			m += fmt.Sprintf(". Atenção: %d destinatário(s) usam chave clássica, sem proteção pós-quântica.", classic)
		}
		return outcome{msg: m}, nil
	})
}

// decryptKeys descriptografa com uma chave privada. A chave vem de um arquivo
// (identity) ou do keychain (keychainPub). Um dos dois, nunca os dois.
//
// Por que proibir os dois: deixa claro de onde veio a chave. Se o usuário escolheu
// um arquivo e também digitou uma chave pública, o resultado seria ambíguo.
//
// Avisa se o arquivo de chave tem permissão para outros usuários, como o ssh.
func (b *bridge) decryptKeys() {
	src, dst, opts, msg := b.readFilePaths()
	if msg != "" {
		b.setStatus(false, "error", msg)
		return
	}

	idPath := ""
	if u := b.props.Value(keyIdentity).ToString(); u != "" {
		p, err := toLocalPath(u)
		if err != nil {
			b.setStatus(false, "error", pathMessage(err, ""))
			return
		}
		idPath = p
	}
	pub := strings.TrimSpace(b.props.Value(keyKeychainPub).ToString())

	if idPath != "" && pub != "" {
		b.setStatus(false, "error", "Use o arquivo de chave ou o keychain, não os dois.")
		return
	}
	if idPath == "" && pub == "" {
		b.setStatus(false, "error", "Escolha a chave privada ou informe a chave pública para buscar no keychain.")
		return
	}

	b.runAsync(func() (outcome, error) {
		ids, loose, err := loadIdentities(idPath, pub)
		if err != nil {
			return outcome{}, err
		}
		if err := service.DecryptFileWith(src, dst, ids, opts); err != nil {
			return outcome{}, err
		}
		m := "Descriptografado: " + filepath.Base(dst)
		if loose {
			m += ". Atenção: a chave tem permissão aberta para outros usuários; use 600."
		}
		return outcome{msg: m}, nil
	})
}

// deleteKeychain remove do keychain a chave guardada para a chave pública em
// keychainPub. Não toca em arquivo de chave no disco.
//
// Por que só a pública: a tela não tem a privada, e a pública é o índice do item.
// Quem chama confirma antes (diálogo no QML), porque remover não tem volta.
//
// A validação da forma da chave acontece em keychain.Delete, antes de qualquer
// comando; por isso uma chave privada colada aqui é recusada sem ir para o argv.
func (b *bridge) deleteKeychain() {
	pub := strings.TrimSpace(b.props.Value(keyKeychainPub).ToString())
	b.runAsync(func() (outcome, error) {
		ctx, cancel := keychainContext()
		defer cancel()
		if err := keychain.Delete(ctx, pub); err != nil {
			return outcome{}, err
		}
		// Sai da lista mesmo sem confirmação do keychain. Trade-off: se o item
		// bloqueado sobreviver, ele some da tela; o keychain continua com ele.
		if b.store == nil {
			return outcome{}, errNoStore
		}
		if err := b.store.RemovePrivate(pub); err != nil {
			return outcome{}, err
		}
		return outcome{msg: "Pedido de remoção enviado ao keychain; não consegui confirmar que a chave foi apagada. Um arquivo de chave no disco não é alterado."}, nil
	})
}

// loadIdentities carrega as chaves privadas do arquivo, ou do keychain se path
// estiver vazio. Devolve também se o arquivo tem permissão aberta (só o caso do
// arquivo; o keychain não tem esse aviso).
//
// Segurança: no caminho do keychain, o buffer protegido é destruído logo depois
// de virar identidades. A biblioteca age ainda copia a chave no heap (limite
// conhecido, ver o pacote keys).
func loadIdentities(path, pub string) ([]age.Identity, bool, error) {
	if path != "" {
		return keys.LoadIdentities(path)
	}
	ctx, cancel := keychainContext()
	defer cancel()
	var ids []age.Identity
	err := keychain.Load(ctx, pub, func(secret []byte) error {
		var perr error
		ids, perr = keys.ParseIdentityContent(secret)
		if perr != nil {
			return perr
		}
		// Vínculo: a chave guardada sob o índice pub tem que ser de fato a chave pub.
		// Sem isso, um item trocado no keychain faria o app usar outra chave em silêncio.
		derived, derr := keys.PublicKeys(ids)
		if derr != nil || !containsString(derived, pub) {
			return errKeyMismatch
		}
		return nil
	})
	return ids, false, err
}

// openStore abre o índice no caminho padrão. Se não der (sem pasta de configuração),
// devolve nil e as operações de chave avisam o usuário em vez de falhar em silêncio.
func openStore() *keystore.Store {
	path, err := keystore.DefaultPath()
	if err != nil {
		return nil
	}
	return keystore.Open(path)
}

// keyView é o que a tela recebe de cada chave: chave pública (para ações como
// copiar e exportar), rótulo e fingerprint (o que a lista mostra). Não há segredo.
type keyView struct {
	Pub         string `json:"pub"`
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
}

// keysView é o índice inteiro enviado à tela.
type keysView struct {
	Private  []keyView `json:"private"`
	Contacts []keyView `json:"contacts"`
}

// publishKeys copia o índice (chaves privadas e contatos) para o QML, como JSON.
// Só traz chaves públicas, rótulos e fingerprints; nada de segredo entra aqui.
//
// Por que listas não nulas: JSON de slice nil vira null, e o QML teria que tratar
// isso em todo lugar. Só roda na thread principal.
func (b *bridge) publishKeys() {
	const empty = `{"private":[],"contacts":[]}`
	v := keysView{Private: []keyView{}, Contacts: []keyView{}}
	if b.store != nil {
		if idx, err := b.store.List(); err == nil {
			for _, e := range idx.Private {
				v.Private = append(v.Private, keyView{e.Pub, e.Label, keys.Fingerprint(e.Pub)})
			}
			for _, e := range idx.Contacts {
				v.Contacts = append(v.Contacts, keyView{e.Pub, e.Label, keys.Fingerprint(e.Pub)})
			}
		}
	}
	out := empty
	if data, err := json.Marshal(v); err == nil {
		out = string(data)
	}
	b.props.Insert(keyKeysJSON, qt.NewQVariant14(out))
}

// importKey importa um arquivo de chave privada para o keychain e registra no índice.
//
// Regras: o arquivo precisa ter exatamente uma identidade. A chave pública vem da
// própria chave (PublicKeys), nunca de um comentário do arquivo. O conteúdo vai
// para o keychain direto da memória protegida, e o buffer é destruído ao final.
func (b *bridge) importKey() {
	label := keystore.Clean(b.props.Value(keyLabel).ToString())
	path, err := toLocalPath(b.props.Value(keyImportFile).ToString())
	if err != nil || path == "" {
		b.setStatus(false, "error", pathMessage(err, "Escolha o arquivo da chave privada."))
		return
	}
	b.runAsync(func() (outcome, error) {
		content, _, err := keys.ReadKeyFile(path)
		if err != nil {
			return outcome{}, err
		}
		defer content.Destroy()

		ids, err := keys.ParseIdentityContent(content.Bytes())
		if err != nil {
			return outcome{}, err
		}
		if len(ids) != 1 {
			return outcome{}, errImportCount
		}
		pubs, err := keys.PublicKeys(ids)
		if err != nil {
			return outcome{}, err
		}
		pub := pubs[0]

		ctx, cancel := keychainContext()
		defer cancel()
		if err := keychain.Save(ctx, pub, content.Bytes()); err != nil {
			return outcome{}, err
		}
		if b.store == nil {
			return outcome{}, errNoStore
		}
		if err := b.store.AddPrivate(pub, label); err != nil {
			return outcome{}, err
		}
		return outcome{msg: "Chave importada e guardada no keychain.", publicKey: pub}, nil
	})
}

// exportKey grava a chave privada do keychain em um arquivo novo (0600).
//
// Regras: a chave é lida com keychain.Load, que entrega o conteúdo em memória
// protegida só durante o callback. O callback confere que o conteúdo é uma chave
// válida cuja pública é a pedida, e só então grava. Não sobrescreve arquivo existente.
//
// Limite: ParseIdentityContent cria strings da chave no heap do Go (ver pacote keys).
// O arquivo exportado é uma cópia da chave, então a responsabilidade de guardá-lo é
// do usuário; a tela avisa antes.
func (b *bridge) exportKey() {
	pub := strings.TrimSpace(b.props.Value(keyKeychainPub).ToString())
	dst, err := toLocalPath(b.props.Value(keyExportFile).ToString())
	if err != nil || dst == "" {
		b.setStatus(false, "error", pathMessage(err, "Escolha onde salvar a chave."))
		return
	}
	b.runAsync(func() (outcome, error) {
		ctx, cancel := keychainContext()
		defer cancel()
		err := keychain.Load(ctx, pub, func(secret []byte) error {
			ids, err := keys.ParseIdentityContent(secret)
			if err != nil {
				return err
			}
			derived, err := keys.PublicKeys(ids)
			if err != nil || !containsString(derived, pub) {
				return errKeyMismatch
			}
			if err := keys.WriteSecretFile(dst, secret); err != nil {
				if errors.Is(err, service.ErrExists) {
					return errKeyFileExists
				}
				return err
			}
			return nil
		})
		if err != nil {
			return outcome{}, err
		}
		return outcome{msg: "Chave exportada para " + filepath.Base(dst) + ". Guarde esse arquivo em local seguro."}, nil
	})
}

// importContacts lê um arquivo de destinatários (uma chave pública por linha) e
// registra cada chave como contato. Um arquivo de uma chave usa o nome do arquivo
// como rótulo; com várias, numera.
//
// Erro de leitura vazia vira ErrNoPublicKeys, porque ReadKeyFile foi escrito para
// arquivos de chave privada e a mensagem dele não serve aqui.
func (b *bridge) importContacts() {
	path, err := toLocalPath(b.props.Value(keyImportFile).ToString())
	if err != nil || path == "" {
		b.setStatus(false, "error", pathMessage(err, "Escolha o arquivo com as chaves públicas."))
		return
	}
	b.runAsync(func() (outcome, error) {
		content, _, err := keys.ReadKeyFile(path)
		if errors.Is(err, keys.ErrInvalidKey) {
			return outcome{}, keys.ErrNoPublicKeys
		}
		if err != nil {
			return outcome{}, err
		}
		defer content.Destroy()

		pubs, err := keys.ParsePublicKeyFile(content.Bytes())
		if err != nil {
			return outcome{}, err
		}
		if b.store == nil {
			return outcome{}, errNoStore
		}
		base := filepath.Base(path)
		for i, pub := range pubs {
			label := base
			if len(pubs) > 1 {
				label = fmt.Sprintf("%s %d", base, i+1)
			}
			if err := b.store.AddContact(pub, keystore.Clean(label)); err != nil {
				return outcome{}, err
			}
		}
		return outcome{msg: fmt.Sprintf("%d contato(s) importado(s).", len(pubs))}, nil
	})
}

// exportPublic grava a chave pública (de um contato ou da própria chave) em um
// arquivo novo, no formato de destinatários. A chave pública não é segredo, então
// não passa por memória protegida.
func (b *bridge) exportPublic() {
	pub := strings.TrimSpace(b.props.Value(keyContactPub).ToString())
	label := keystore.Clean(b.props.Value(keyLabel).ToString())
	dst, err := toLocalPath(b.props.Value(keyExportFile).ToString())
	if err != nil || dst == "" {
		b.setStatus(false, "error", pathMessage(err, "Escolha onde salvar a chave pública."))
		return
	}
	b.runAsync(func() (outcome, error) {
		if err := keys.WritePublicFile(dst, label, pub); err != nil {
			if errors.Is(err, service.ErrExists) {
				return outcome{}, errKeyFileExists
			}
			return outcome{}, err
		}
		return outcome{msg: "Chave pública exportada para " + filepath.Base(dst) + "."}, nil
	})
}

// contactChange adiciona ou remove um contato (chave pública de outra pessoa).
// Operação curta e sem segredo: roda na thread principal, sem goroutine.
// A validação da chave pública fica em keystore (keys.ValidPublicKey).
func (b *bridge) contactChange(add bool) {
	pub := strings.TrimSpace(b.props.Value(keyContactPub).ToString())
	label := keystore.Clean(b.props.Value(keyLabel).ToString())
	if b.store == nil {
		b.setStatus(false, "error", errNoStore.Error())
		return
	}
	var err error
	msg := "Contato removido."
	if add {
		err = b.store.AddContact(pub, label)
		msg = "Contato adicionado."
	} else {
		err = b.store.RemoveContact(pub)
	}
	b.publishKeys()
	if err != nil {
		b.setStatus(false, "error", describe(err))
		return
	}
	b.setStatus(false, "ok", msg)
}

// keychainContext dá prazo às operações do keychain. Dois minutos cobrem o tempo
// de o usuário digitar a senha da carteira; depois disso o app desiste e avisa.
func keychainContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Minute)
}

// errKeyMismatch: a chave guardada não corresponde à chave pública pedida.
var errKeyMismatch = errors.New("a chave guardada no keychain não corresponde à chave pública pedida")

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// inspect lê o cabeçalho de um arquivo e devolve só o resumo das contagens.
//
// Não pede senha nem chave. O resumo é montado por agecrypt.Header.String, que
// usa só contagens e frases fixas, nunca texto vindo do arquivo.
func (b *bridge) inspect() {
	p, err := toLocalPath(b.props.Value(keyInspectSrc).ToString())
	if err != nil || p == "" {
		b.setStatus(false, "error", pathMessage(err, "Escolha o arquivo para inspecionar."))
		return
	}
	b.runAsync(func() (outcome, error) {
		h, err := service.InspectFile(p)
		if err != nil {
			return outcome{}, err
		}
		return outcome{msg: "Cabeçalho lido.", inspect: h.String()}, nil
	})
}

// parseKind converte o texto da tela no tipo de chave. Recusa valores
// desconhecidos em vez de assumir um padrão em silêncio.
func parseKind(s string) (keys.Kind, error) {
	switch s {
	case "hybrid":
		return keys.Hybrid, nil
	case "classic":
		return keys.Classic, nil
	}
	return 0, keys.ErrUnknownKind
}

// toLocalPath converte a URL que o FileDialog devolve (file://...) em caminho local.
//
// Vazio devolve "" sem erro. Para o resto, usamos QUrl do Qt, que é o parser que
// o FileDialog espera. Alternativa rejeitada: url.Parse do Go. Ela não conhece
// as regras de caminho do Qt.
//
// Regra de host (item 1.4): QUrl.isLocalFile aceita file://servidor/caminho,
// porque considera o host como local. Por isso conferimos Host() à mão. Só
// vazio ou "localhost" passa. Um caminho remoto lido como local daria
// comportamento inesperado.
func toLocalPath(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	u := qt.QUrl_FromUserInput(s)
	if !u.IsLocalFile() {
		return "", errNotLocal
	}
	if h := u.Host(); h != "" && h != "localhost" {
		return "", errNotLocal
	}
	p := u.ToLocalFile()
	if p == "" {
		return "", errNotLocal
	}
	return filepath.Clean(p), nil
}

// pathMessage escolhe a mensagem para um caminho inválido ou ausente.
//
// Se a conversão da URL falhou (err != nil), a mensagem diz que só há suporte a
// arquivos locais. Se a conversão deu certo, mas o caminho veio vazio, a
// mensagem pede para escolher o arquivo.
func pathMessage(err error, vazio string) string {
	if err != nil {
		return "Apenas arquivos locais são suportados."
	}
	return vazio
}

// describe traduz o erro em uma mensagem curta para a tela.
//
// Regras:
//   - Mensagens em português. Sem caminhos e sem conteúdo do arquivo.
//   - errors.Is, porque o erro pode vir embrulhado (wrapped) por outra camada.
//   - Mensagens de validação (destinatários, senha) usam err.Error(). Esses textos
//     são fixos no código e nunca repetem o que o usuário digitou.
//   - Senha errada e arquivo inválido usam a mesma mensagem. Ela cobre os dois casos.
//   - Erro não listado cai em "A operação falhou.". Isso esconde a causa real.
//
// Alternativa rejeitada: mostrar o erro bruto. Ele pode vazar detalhes do
// sistema de arquivos ou do conteúdo.
func describe(err error) string {
	switch {
	case errors.Is(err, service.ErrExists):
		return "O destino já existe. Marque “Sobrescrever” para substituí-lo."
	case errors.Is(err, service.ErrSameFile):
		return "Origem e destino são o mesmo arquivo."
	case errors.Is(err, service.ErrNotRegular):
		return "A origem não é um arquivo comum."
	case errors.Is(err, agecrypt.ErrDecrypt):
		return "Senha incorreta ou arquivo inválido."
	case errors.Is(err, agecrypt.ErrNoMatchingKey):
		return "Nenhuma das chaves informadas abre este arquivo."
	case errors.Is(err, agecrypt.ErrNotAge):
		return agecrypt.ErrNotAge.Error()
	case errors.Is(err, agecrypt.ErrPassphraseTooShort),
		errors.Is(err, agecrypt.ErrBlankPassphrase),
		errors.Is(err, agecrypt.ErrPassphraseTooLong),
		errors.Is(err, agecrypt.ErrEmptyPassphrase),
		errors.Is(err, agecrypt.ErrNoRecipients),
		errors.Is(err, agecrypt.ErrTooManyRecipients),
		errors.Is(err, agecrypt.ErrNoIdentities),
		errors.Is(err, agecrypt.ErrRecipientsTextTooLarge),
		errors.Is(err, agecrypt.ErrInvalidRecipient),
		errors.Is(err, agecrypt.ErrPrivateKeyInRecipients),
		errors.Is(err, agecrypt.ErrMixedRecipients):
		return err.Error()
	case errors.Is(err, keys.ErrInvalidKey),
		errors.Is(err, keys.ErrNotRegular),
		errors.Is(err, keys.ErrTooLarge),
		errors.Is(err, keys.ErrUnknownKind),
		errors.Is(err, keychain.ErrUnavailable),
		errors.Is(err, keychain.ErrNotFound),
		errors.Is(err, keychain.ErrTooLarge),
		errors.Is(err, keychain.ErrInvalidPublicKey),
		errors.Is(err, keychain.ErrDeleteFailed),
		errors.Is(err, keychain.ErrLookupFailed),
		errors.Is(err, keychain.ErrEmptySecret),
		errors.Is(err, keychain.ErrTimedOut),
		errors.Is(err, errKeyMismatch),
		errors.Is(err, errImportCount),
		errors.Is(err, keys.ErrNoPublicKeys),
		errors.Is(err, keys.ErrTooManyKeys),
		errors.Is(err, errNoStore),
		errors.Is(err, keystore.ErrCorrupt),
		errors.Is(err, keys.ErrInvalidPublicKey),
		errors.Is(err, errKeyFileExists):
		return err.Error()
	case errors.Is(err, os.ErrNotExist):
		// Sem o caminho: o erro do sistema costuma incluí-lo.
		return "Arquivo não encontrado."
	case errors.Is(err, os.ErrPermission):
		return "Permissão negada no arquivo ou no diretório."
	case errors.Is(err, syscall.ENOSPC):
		return "Não há espaço em disco suficiente."
	default:
		return "A operação falhou."
	}
}
