// Package hygiene contém testes estáticos sobre o código de produção. Eles
// não executam o app: leem a árvore de fontes com go/parser e procuram padrões
// que vazariam chave ou senha (cópias sem controle, impressão em log).
package hygiene
