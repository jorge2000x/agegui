# Segurança no tratamento de senhas

Este documento resume as práticas aplicadas em `internal/agecrypt`,
`internal/service` e `cmd/agegui`, o que elas garantem e o que **não** garantem.

A memória protegida usa a biblioteca **memguard**. A implementação própria
anterior (`internal/secmem`) foi removida desta versão; ela continua na branch
`secmem-antigo`, para referência.

## Fontes consultadas

- Golang-nuts, "Security at handling passwords": usar `[]byte` zerado em vez de
  `string`; o GC e o swap podem copiar a memória, então zerar não é garantia
  total; quem precisa de memória zerada deve usar mmap + mlock diretamente.
  <https://groups.google.com/g/golang-nuts/c/KvgjNbCXTY4>
- Linux Documentation Project, *Secure Programs HOWTO* §11.4, "Specially Protect
  Secrets (Passwords and Keys) in User Memory": mlock contra swap, zerar logo
  após o uso, cuidado com o otimizador que remove zeragens, desativar core dumps,
  e impedir leitura da memória por outros processos (dumpable/ptrace).
  <https://www.iitk.ac.in/LDP/HOWTO/Secure-Programs-HOWTO/protect-secrets.html>
- memguard (awnumar), biblioteca Go para memória protegida: alocação fora do
  heap do Go, mlock, zeragem, desativação de core dumps e limpeza ao sair por
  sinal. <https://github.com/awnumar/memguard>
- OWASP Secrets Management Cheat Sheet (princípios gerais: mínimo de cópias,
  tempo de vida curto).
  <https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html>

## O que é aplicado

| Prática | Onde |
|---|---|
| Senha fora do heap do Go, em memória travada (mlock; sem swap) | `memguard.NewBufferFromBytes` (`cmd/agegui/bridge.go`, `receivePassphrase`) |
| Travamento de memória testado antes da janela abrir; sem ele o app não abre | `checkLockedMemory` (`cmd/agegui/memlock.go`), `cmd/agegui/main.go` |
| Pânico do memguard ao travar memória em tempo de execução vira erro, e a senha não é guardada | `protectPassphrase` (`cmd/agegui/memlock.go`), `receivePassphrase` |
| Uma operação por vez, checada no Go (não só no QML) | `bridge.busy` (`cmd/agegui/bridge.go`) |
| Limpeza das senhas ao sair, também pelos caminhos de erro | `defer memguard.Purge()`, `memguard.SafeExit` (`main.go`) |
| Senha congelada (somente leitura) depois de criada | `NewBufferFromBytes` (já congela) |
| Zeragem do buffer ao destruir | `LockedBuffer.Destroy` |
| Zeragem do `[]byte` de origem quando a proteção falha | `receivePassphrase` (`memguard.WipeBytes`) |
| Zeragem dos buffers de E/S usados nos fluxos | `EncryptStream`, `DecryptStream` (`memguard.WipeBytes`) |
| Senha vive num único buffer protegido; `agecrypt` e `service` só leem (buffer emprestado), e o dono o destrói | `cmd/agegui/bridge.go` (`startOperation`), `internal/service`, `internal/agecrypt` |
| Senha passada ao age sem cópia do app (string aponta para memória travada; a cópia interna do age não é zerável, ver limitação 1) | `passString` |
| Chave privada lida em memória travada e zerada ao fim | `keys.LoadIdentities`, `keys.Generate` |
| Chave privada nunca vai para a tela: a GUI só mostra a chave pública | `cmd/agegui/Main.qml` (`pubField`), `cmd/agegui/bridge.go` |
| Chave privada gerada gravada com permissão 0600, sem sobrescrever | `keys.WriteFile` → `service.WriteNew` |
| Aviso se o arquivo de chave tiver permissão aberta (ex.: 0644) | `keys.LoadIdentities` |
| Chave no keychain: enviada por stdin e lida por stdout, nunca em argv | `internal/keychain` (`secret-tool`) |
| A chave pública usada como índice é validada (prefixo `age1`, sem espaços) antes de virar argumento; uma chave privada colada é recusada sem ir para o argv | `internal/keychain` (`checkPublicKey`) |
| Excluir do keychain pede confirmação e não lê o segredo (usa só `clear`) | `cmd/agegui/Main.qml`, `keychain.Delete` |
| Erro de conteúdo de chave não ecoa a linha inválida | `keys.ParseIdentityContent` (`ErrInvalidKey`) |
| Chave privada colada no campo de destinatários é recusada, sem eco | `agecrypt.ParseRecipientsText` (`ErrPrivateKeyInRecipients`) |
| Senha errada e chave que não casa têm erros separados, sem revelar segredo | `agecrypt.decryptCore`, `DecryptStream`, `DecryptWithIdentities` |
| Sem core dumps (`RLIMIT_CORE = 0`) | `memguard`, na inicialização do pacote |
| Páginas do segredo excluídas de core dumps (`MADV_DONTDUMP`) | `memguard` (via `memcall`, só Linux) |
| Processo não legível por ptrace nem por `/proc/<pid>/mem` (`PR_SET_DUMPABLE = 0`) | `cmd/agegui/harden_linux.go` |
| Harden chamado no início da GUI, antes de qualquer senha; falha encerra o app | `cmd/agegui/main.go` |
| Ctrl+C e SIGTERM: remove temporários e encerra (memguard limpa as senhas ao sair) | `memguard.CatchSignal` (`cmd/agegui/main.go`), `service.RemoveActiveTemps` |
| Mensagens de erro sem a senha; erros de descriptografia genéricos | `agecrypt`, `cmd/agegui/bridge.go` (`describe`) |
| Senha da GUI entregue ao Go uma única vez; campo limpo na mesma chamada | `cmd/agegui/Main.qml` (`run`), `cmd/agegui/bridge.go` (`receivePassphrase`) |
| Senha de confirmação comparada no QML; nunca exibida nem registrada | `cmd/agegui/Main.qml` |
| Campo com `echoMode` de senha, sem sugestão de texto nem autocorreção | `Kirigami.PasswordField` |
| Arquivo de saída escrito em temporário no mesmo diretório (permissão 0600) e trocado de forma atômica; sem saída parcial | `internal/service` (`renameio.TempFile`, `CloseAtomicallyReplace`) |
| Sem sobrescrever, o destino é criado com `link(2)`, que falha se ele já existir (fecha a corrida de checagem e troca) | `internal/service` (`publish`) |
| Origem é aberta antes e conferida pelo arquivo aberto (fstat), não pelo caminho | `internal/service` (`transform`) |
| Temporário removido em erro, cancelamento ou sinal | `internal/service` (`Cleanup`, `RemoveActiveTemps`) |
| Descriptografia não substitui o destino existente sem confirmação explícita | `internal/service` (`ErrExists`, `Options.Overwrite`) |
| Origem e destino iguais são recusados (não apaga a origem) | `internal/service` (`ErrSameFile`) |
| Thread Qt recebe o resultado por `mainthread`; a operação roda em goroutine | `cmd/agegui/bridge.go` |
| Erros de disco ou leitura não aparecem como "senha incorreta" | `agecrypt.decryptFailure` |
| Só arquivos locais são aceitos; host diferente de vazio ou `localhost` é recusado | `cmd/agegui/bridge.go` (`toLocalPath`) |
| Interface QML embutida no binário, sem busca de arquivo no disco | `cmd/agegui/main.go` (`go:embed`) |
| Aplicativo encerra com erro se a interface QML não carregar | `cmd/agegui/main.go` |

## Diferenças em relação à implementação anterior (secmem)

Esta seção lista o que mudou com a troca para o memguard. Os itens marcados
como perdidos não são cobertos hoje.

- **Mantido com outro mecanismo:** `MADV_DONTDUMP` (agora feito pelo memguard).
  Nada muda para o usuário.
- **Mantido com arquivo próprio:** `PR_SET_DUMPABLE = 0` (`harden_linux.go`).
  O memguard não faz isso.
- **Perdido: `MADV_WIPEONFORK`.** Filhos criados por fork não recebem páginas
  zeradas. O app não cria processos filhos com a senha em memória, então o impacto
  é pequeno, mas a proteção deixou de existir.
- **Perdido no macOS: `MADV_ZERO_WIRED_PAGES`.** O kernel deixa de zerar as páginas
  travadas ao sair do processo. Em macOS, a proteção anterior não é reproduzida.
- **Mudou: falha de memória vira pânico, não erro.** Antes, o secmem devolvia
  erro e o app tratava. O memguard entra em pânico: limpa os buffers e, se nada
  capturar, o processo cai. O app testa o travamento no início (`checkLockedMemory`),
  e a falha em tempo de execução é capturada em `protectPassphrase`. O memguard
  limpa antes do pânico, então um fracasso não deixa segredo parcialmente limpo.
- **Perdido: rede de segurança do GC (finalizer).** Um buffer esquecido sem
  `Destroy` não é liberado pelo coletor de lixo. Ele fica na lista global do
  memguard até `Destroy` ou até o `Purge` ao sair. O código destrói as senhas em
  todos os caminhos (sucesso, erro, `Close`).

## Limitações (o que não é garantido)

1. **A biblioteca age copia a senha** para um slice próprio no heap do Go
   (`NewScryptRecipient` / `NewScryptIdentity`). Essa cópia não pode ser zerada
   daqui. Esta é a principal lacuna; só uma mudança na biblioteca ou um
   derivador de chave próprio a resolveria.
2. **A GUI (QML/JavaScript e Qt) também mantém a senha** em strings imutáveis
   e QString antes de chegar ao Go: o `TextField` guarda o texto até ser limpo,
   o `QVariant` do `QQmlPropertyMap` cria uma cópia, e o `miqt` converte a
   string em `QString` com cópia não zerável. Só a cópia no Go vai para memória
   travada e é destruída; as cópias do lado Qt ficam no heap até o GC. Uma
   alternativa sem campo de texto (captura de teclas no próprio Go) reduziria
   essas cópias, mas não foi implementada. `gc()` no QML libera objetos
   inacessíveis, mas não apaga o conteúdo deles.
3. **Cache de CPU e registradores** não são controláveis em espaço de usuário.
4. **Hibernação** grava a RAM no disco; mitigação depende do sistema (criptografia
   de swap/hibernação), não do programa.
5. **Texto claro de arquivos grandes não é travado**: só a senha vai para memória
   travada. Um arquivo maior que o limite de `RLIMIT_MEMLOCK` não caberia.
6. **Windows não é suportado.** O memguard compila em Windows, mas o app não foi
   testado nem protegido naquela plataforma (`harden_other.go` não faz nada).
7. **Root** lê a memória de qualquer processo. No macOS não há equivalente seguro
   a `PR_SET_DUMPABLE`: `PT_DENY_ATTACH` impediria depuração legítima.
8. `RLIMIT_MEMLOCK` baixo (ex.: 64 KiB em algumas distros) faz o app recusar a
   abertura, com a mensagem para verificar `ulimit -l`. O teste roda no início, mas
   um limite que caia durante a execução ainda derruba o processo (pânico do
   memguard, capturado só na troca de senha). O padrão de 8 MiB basta.
9. **Sem hard link, a checagem de destino volta a ser uma corrida.** Em sistemas
   sem `link(2)` (FAT, exFAT), sem sobrescrita o app checa a existência e depois
   faz rename. Se alguém criar o arquivo nesse intervalo, ele é substituído.
   Em ext4, btrfs, xfs e outros com hard link, a proteção é atômica (`publish`).
10. **Operação não é cancelável nem esperada no fechamento.** O app recusa fechar
    durante uma operação (QML e Go com `busy`). `bridge.Close` não espera a
    goroutine, porque isso travaria: ela precisa da thread principal.
11. **A biblioteca age também copia a chave privada** em strings imutáveis no heap
    (`ParseIdentities` e `X25519Identity.String()`). Mesma situação da senha: a
    cópia não pode ser zerada pelo app.
12. **Buffers internos do age não são zerados.** `stream.DecryptReader` mantém um
    buffer de 64 KiB com texto claro (`out`) e `stream.EncryptWriter` um
    `bytes.Buffer`. O app zera só os próprios buffers de cópia.
13. **Page cache e swap.** O texto claro de arquivos passa pelo page cache do
    kernel e pode ir para a swap sem criptografia. Pelo espaço do usuário não há
    como impedir isso; a mitigação é a criptografia de swap do sistema.
14. **Temporários órfãos.** Se o processo morrer por SIGKILL ou queda de energia, o
    temporário de saída (`.<nome><aleatório>`, 0600) pode ficar no disco com texto
    claro parcial. Não há varredura na inicialização. A alternativa robusta é
    `O_TMPFILE` + `linkat` (Linux), ainda não implementada.
15. **Durabilidade.** Não há `fsync` do diretório pai depois do rename. Em queda de
    energia, o arquivo final pode não aparecer.
16. **Keychain fora do controle do app.** `secret-tool`, libsecret e o D-Bus mantêm
    cópias do segredo que o app não zera. O pipe do kernel também passa o segredo
    em trânsito. O app garante só os próprios buffers.
17. **Qt/QML e bridge.** Senha e chaves que passam pelo QML ficam em `QVariant`
    (cópia do `QQmlPropertyMap`) e em strings Go criadas por `value.ToString()`
    (`handlePassphrase`), que não são zeráveis. Por isso a senha é o único segredo
    digitado na tela. Chaves privadas entram só por arquivo ou keychain, nunca
    por campo de texto. O campo de destinatários aceita apenas chaves públicas.
18. **Decisão sobre `unsafe` em `passString`.** A conversão `unsafe.String` é
    mantida de propósito: `string(b)` criaria uma cópia não travada e não zerável,
    o que aumentaria a exposição. A cópia interna do age (limitação 1) existe de
    qualquer forma, então a conversão não é a origem do risco.

## Testes

Os testes ficam em `gui/tests/`. A proteção de memória (mlock, zeragem,
desativação de core dumps) é do memguard, que tem os próprios testes.

- `agecrypt_test.go`: ida e volta (armadura e binário), aleatoriedade, regras de
  senha na criação, erro genérico na descriptografia (senha errada, curta ou
  longa), adulteração e truncamento, teto de custo do scrypt, mensagens de erro
  sem a senha, senha emprestada que não muda, regressão do buffer congelado
  (SIGSEGV), erros de E/S que não viram "senha incorreta".
- `service_test.go`: ida e volta de arquivo, permissão 0600, sem temporário após
  sucesso, sem arquivo após senha errada, origem igual ao destino, destino
  existente sem sobrescrita, origem que não é arquivo comum, senha que não muda
  em erro antecipado.
- A GUI é verificada na CI apenas por um teste de fumaça (offscreen, o app deve
  iniciar sem erro). Não há teste de interação da tela.
- `RemoveActiveTemps` (limpeza por sinal) não tem teste automatizado: exigiria
  enviar sinal a um processo de teste em andamento.
