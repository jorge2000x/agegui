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
| Senha de entrada zerada pelo pacote, também em caso de erro | `takePassphrase`, `secmem.FromBytes` |
| Sem cópia extra para a API do age (string aponta para memória travada) | `passString` |
| Sem core dumps (`RLIMIT_CORE = 0`) | `secmem.Harden` |
| Harden chamado no início da GUI, antes de qualquer senha | `main.go` |
| Mensagens de erro sem a senha; erros de descriptografia genéricos | `agecrypt` |

## Limitações (o que não é garantido)

1. **A biblioteca age copia a senha** para um slice próprio no heap do Go
   (`NewScryptRecipient` / `NewScryptIdentity`). Essa cópia não pode ser zerada
   daqui. Esta é a principal lacuna; só uma mudança na biblioteca ou um
   derivador de chave próprio a resolveria.
2. **A GUI (QML/JavaScript) também mantém a senha** em strings imutáveis antes de
   chegar ao Go. Isso não pode ser zerado pelo Go.
3. **Cache de CPU e registradores** não são controláveis em espaço de usuário.
4. **Hibernação** grava a RAM no disco; mitigação depende do sistema (criptografia
   de swap/hibernação), não do programa.
5. **Texto claro de arquivos grandes não é travado**: só a senha vai para memória
   travada. Um arquivo maior que o limite de `RLIMIT_MEMLOCK` não caberia.
6. **Windows não é suportado**: `secmem` só compila em Unix (Linux e macOS), e
   `agecrypt` depende dele.
7. **Root** lê a memória de qualquer processo. Além disso, `Harden` não impede que
   outros processos do mesmo usuário leiam a memória via ptrace/`/proc`: a proteção
   `PR_SET_DUMPABLE = 0` (Linux) foi removida ao juntar o pacote num único arquivo,
   pois ela não existe no macOS.
8. `RLIMIT_MEMLOCK` baixo (ex.: 64 KiB em algumas distros) faz `secmem.New`
   falhar. Verifique com `ulimit -l`; o padrão de 8 MiB basta para senhas.

## Testes

- `secmem`: travamento (`Locked`), zeragem (`Wipe`, `Destroy`), cópia com zeragem
  da origem (`FromBytes`), tamanhos inválidos, desativação de core dumps.
  O código-fonte está em `internal/secmem/secmem.go` (arquivo único, Unix).
- `agecrypt`: senha zerada após sucesso e após erro; demais testes de
  criptografia listados em `agecrypt_test.go`.
- Não há teste automatizado das páginas de guarda (exigiria provocar uma falha
  de segmentação num processo filho).
