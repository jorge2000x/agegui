# Segurança no tratamento de senhas

Este documento resume as práticas aplicadas em `internal/secmem` e
`internal/agecrypt`, o que elas garantem e o que **não** garantem.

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
  runtime, mlock, páginas de guarda, criptografia em memória, zeragem.
  <https://www.github.com/awnumar/memguard>
- OWASP Secrets Management Cheat Sheet (princípios gerais: mínimo de cópias,
  tempo de vida curto).
  <https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html>

## O que é aplicado

| Prática | Onde |
|---|---|
| Senha fora do heap do Go (mmap), não movida pelo runtime | `secmem.New` |
| `mlock`: senha não vai para o swap; falha fechada se não conseguir | `secmem.New` (`ErrNotLocked`) |
| Páginas de guarda (PROT_NONE) antes e depois do buffer | `secmem.New` |
| Zeragem antes de liberar (`clear`), inclusive padding da página | `secmem.Buffer.Destroy` |
| Senha vive num único buffer protegido; `agecrypt` e `service` só leem (buffer emprestado), e o dono o destrói | `secmem.FromBytes`, `cmd/agegui/bridge.go` (`startOperation`) |
| Sem cópia extra para a API do age (string aponta para memória travada) | `passString` |
| Sem core dumps (`RLIMIT_CORE = 0`) | `secmem.Harden` |
| Páginas do segredo excluídas de core dumps, inclusive via pipe (`MADV_DONTDUMP`) | `secmem_linux.go` |
| Processos filhos recebem páginas zeradas após fork (`MADV_WIPEONFORK`) | `secmem_linux.go` |
| Processo não legível por ptrace/`/proc` de outros processos (`PR_SET_DUMPABLE = 0`) | `secmem_linux.go` |
| Páginas travadas zeradas pelo kernel ao término do processo (`MADV_ZERO_WIRED_PAGES`) | `secmem_darwin.go` |
| Harden chamado no início da GUI, antes de qualquer senha | `cmd/agegui/main.go` |
| Mensagens de erro sem a senha; erros de descriptografia genéricos | `agecrypt` |
| Senha da GUI entregue ao Go uma única vez; campo limpo na mesma chamada | `cmd/agegui/Main.qml` (`run`), `cmd/agegui/bridge.go` (`receivePassphrase`) |
| Senha guardada em memória travada (`secmem`) enquanto aguarda a operação, depois destruída | `cmd/agegui/bridge.go` (`pending`, `startOperation`) |
| Senha de confirmação comparada no QML; nunca exibida nem registrada | `cmd/agegui/Main.qml` |
| Campo com `echoMode` de senha, sem sugestão de texto nem autocorreção | `Kirigami.PasswordField` |
| Arquivo de saída escrito em temporário no mesmo diretório e renomeado (sem saída parcial) | `internal/service` |
| Descriptografia não substitui o destino existente sem confirmação explícita | `internal/service` (`ErrExists`, `Options.Overwrite`) |
| Thread Qt recebe o resultado por `mainthread`; a operação roda em goroutine | `cmd/agegui/bridge.go` |
| Senha lida do QML uma única vez (uma cópia Go, não duas) | `cmd/agegui/bridge.go` (`onValueChanged`) |
| Falha ao reabrir páginas para escrita não derruba o processo: o zeramento é pulado e a região é liberada | `secmem.Destroy`, `secmem.Wipe` (devolve erro) |
| Rede de segurança: buffer coletado sem `Destroy` é liberado pelo GC | `secmem.New` (finalizer) |
| Erros de disco ou leitura não aparecem como "senha incorreta" | `agecrypt.decryptFailure` |
| Só arquivos locais são aceitos; URLs remotas ou com host são recusadas | `internal/fileurl` |
| Aplicativo encerra com erro se a interface QML não carregar | `cmd/agegui/main.go` |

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
   essas cópias, mas não foi implementada.
3. **Cache de CPU e registradores** não são controláveis em espaço de usuário.
4. **Hibernação** grava a RAM no disco; mitigação depende do sistema (criptografia
   de swap/hibernação), não do programa.
5. **Texto claro de arquivos grandes não é travado**: só a senha vai para memória
   travada. Um arquivo maior que o limite de `RLIMIT_MEMLOCK` não caberia.
6. **Windows não é suportado**: `secmem` só compila em Unix, e `agecrypt` depende dele.
7. **Root** lê a memória de qualquer processo. No macOS não há equivalente seguro
   a `PR_SET_DUMPABLE`: `PT_DENY_ATTACH` impediria depuração legítima.
8. `RLIMIT_MEMLOCK` baixo (ex.: 64 KiB em algumas distros) faz `secmem.New`
   falhar. Verifique com `ulimit -l`; o padrão de 8 MiB basta para senhas.

## Testes

- `secmem`: travamento (`Locked`), zeragem (`Wipe`, `Destroy`), cópia com zeragem
  da origem (`FromBytes`), tamanhos inválidos, desativação de core dumps.
  Código comum em `internal/secmem/secmem.go`; proteções por sistema em
  `secmem_linux.go` e `secmem_darwin.go`.
- `service`: criptografia e descriptografia de arquivo, escrita atômica,
  recusa de sobrescrita sem confirmação, recusa de origem e destino iguais.
- `agecrypt`: senha zerada após sucesso e após erro; demais testes de
  criptografia listados em `gui/tests/agecrypt_test.go`.
- `gui/tests/secmem_linux_test.go`: `PR_GET_DUMPABLE` = 0 após `Harden`.
- A GUI é verificada na CI apenas por um teste de fumaça (offscreen, o app
  deve iniciar sem erro). Não há teste de interação da tela.
- Não há teste automatizado das páginas de guarda (exigiria provocar uma falha
  de segmentação num processo filho).
