![Logo do CypherStack](assets/logo.png)

# CypherStack — O Substack Incensurável

[![License: MIT](https://img.shields.io/github/license/ScorpionCodeBr/cypherstack)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/ScorpionCodeBr/cypherstack)](https://github.com/ScorpionCodeBr/cypherstack/stargazers)
[![CI](https://github.com/ScorpionCodeBr/cypherstack/actions/workflows/ci.yml/badge.svg)](https://github.com/ScorpionCodeBr/cypherstack/actions/workflows/ci.yml)

**English:** [README.md](README.md)

**Um Substack que ninguém pode derrubar.** Escritores publicam sob uma chave
criptográfica, não um nome. Leitores seguem autores pela chave pública, não
por conta. Nós voluntários ao redor do mundo armazenam e replicam cada
publicação, para que um texto sobreviva ao seu autor, ao nó de origem e a
qualquer tentativa de remoção.

> **Ideias não são crimes. Anonimato é escudo, não máscara.**
> **Ninguém deve ser atacado por uma ideia em si.**

Sem empresa. Sem servidor central. Sem contas. Sem logs. Sem botão global de
derrubada. Apenas chaves, hashes e voluntários.

- 📜 **[Leia o Manifesto](docs/MANIFESTO.md)** — por que este projeto existe.
- 📐 **[Especificação do Protocolo](docs/SPEC.md)** · **[Arquitetura](docs/ARCHITECTURE.md)** · **[Banco de Dados Descentralizado](docs/DECENTRALIZED_DB.md)**
- 🕶️ **[Anonimato e Modelo de Ameaças](docs/ANONYMITY.md)** — incluindo limites honestos.
- 🔒 **[TLS para nós](docs/TLS.md)** — HTTPS via proxy reverso ou embutido, com configurações prontas.
- ⚖️ **[Modelo de Jurisdição](docs/JURISDICTION.md)** — sem centro para apreender.
- 🗺️ **[Roadmap](ROADMAP.md)** — o que v0.2, v0.3 e v1.0 adicionam.
- 📰 **[Páginas de publicação e RSS/Atom](docs/PUBLICATIONS.md)** — uma página
  estável e um feed padrão por chave de autor, para qualquer leitor de feeds.
- 📱 **[Leitor móvel e leitura offline](docs/MOBILE_AND_OFFLINE.md)** —
  layout responsivo com alvos de toque grandes e publicações já obtidas em
  cache local para leitura sem conexão.
- 💸 **[Gorjetas voluntárias para autores](docs/TIPS.md)** — autores publicam
  endereços de pagamento assinados e leitores pagam diretamente, ou por
  qualquer meio que os dois combinarem fora do protocolo, inclusive
  dinheiro comum. A plataforma nunca paga autores, não processa nada e
  não fica com comissão.
- 🔐 **[Publicações criptografadas opcionais](docs/ENCRYPTED_POSTS.md)** — o
  autor bloqueia o corpo da publicação com uma chave vendida ou compartilhada
  em seu próprio canal; o título permanece público e o nó nunca vê a chave.
- 🌐 **[Um site para navegadores comuns, sustentado pelos próprios nós](docs/NODE_SUSTAINED_SITE.md)**
  — como um leitor sem instalar nada lê sem servidor central: alguém serve
  cada visita, ninguém é o centro. Desenho, limites honestos e prova de
  conceito de espelho assinado executável hoje.

## Download — aplicativo instalado (0.2.1)

**[scorpioncodebr.github.io/cypherstack](https://scorpioncodebr.github.io/cypherstack/)**
— instalador em português para Windows 11, sem pré-requisitos, sem conta e
sem terminal: o leitor e seu próprio nó local em uma única janela, com rede
**desligada por padrão**. O site informa tamanho e SHA-256 do instalador e
explica o aviso do SmartScreen (o instalador ainda não é assinado). Também
há um arquivo único `cypherstack.pyz` para quem já possui Python com PyNaCl.

Formato honesto: o aplicativo instalado escuta apenas no próprio computador,
funcionando como cliente da rede e não como nó público. Dois aplicativos em
máquinas diferentes se encontram por meio de um nó voluntário acessível
adicionado por endereço; não há descoberta automática, bootstrap embutido
nem rede voluntária ativa ainda. Operar um nó público segue o caminho técnico
abaixo.

## Como funciona — em 3 passos

1. **Crie uma identidade.** Um clique gera um par de chaves Ed25519 no
   navegador. Sua chave pública é seu pseudônimo (`anon-e9e23c048349`). Sem
   nome, sem e-mail, sem conta — a chave privada nunca sai do dispositivo.
2. **Escreva e assine.** Sua publicação é assinada localmente e enviada a um
   nó voluntário como um documento endereçado por conteúdo (`cs1-<sha256>`).
   O nó pode verificar; não pode editar.
3. **A rede lembra.** Nós voluntários propagam a publicação via gossip entre
   si. Mesmo que você fique offline — mesmo que o primeiro nó desapareça —
   leitores continuam lendo o texto em qualquer outro nó.

```text
autor (apenas chave) ──assina──► nó voluntário ──gossip──► nós voluntários no mundo
                                                                     │
leitor ◄── publicação verificada ────────────────────────────────────┘
```

## Experimente (em menos de 5 minutos)

Requer Python 3.10+ (e Node.js 20+ apenas se quiser executar o frontend).

```bash
git clone https://github.com/ScorpionCodeBr/cypherstack.git
cd cypherstack

# 1. Execute os testes e a demonstração ponta a ponta
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest tests/ -v
.venv/bin/python scripts/demo.py

# 2. Execute um nó voluntário
.venv/bin/python scripts/run_node.py --name my-node --port 8777

# 3. Execute o frontend (em outro terminal)
cd frontend && npm install && npm run dev   # http://localhost:5173
```

## Execute um nó voluntário

Você é a infraestrutura. Um comando, sem conta e sem logs:

```bash
.venv/bin/python scripts/run_node.py --name node-berlin --port 8777 \
    --peer http://<outro-no>:8777
```

Consulte o [guia de operação](docs/DECENTRALIZED_DB.md#6-volunteer-node-operator-guide).
Para um nó público, sirva HTTPS — veja o [guia TLS](docs/TLS.md) com exemplos
de Caddyfile/nginx, ou `--tls-cert`/`--tls-key` para TLS embutido.

## O que a v0.1 tem — e o que não tem

| A v0.1 tem | A v0.1 NÃO tem |
| ---------- | -------------- |
| Identidades Ed25519 anônimas, armazenamento local de chaves | Assinaturas pagas (apenas desenho — veja `docs/SPEC.md` §8) |
| Publicações assinadas e endereçadas por conteúdo (SHA-256 CID) | Comentários, curtidas, mensagens privadas |
| Nós voluntários com replicação via gossip | Índice global de busca |
| Feed de leitura com seguir / bloquear e filtros no cliente | Suporte a onion-service Tor (feito na v0.2 — veja [`docs/TOR.md`](docs/TOR.md)) |
| Frontend React + biblioteca de referência Python, ambos testados | Qualquer servidor central, conta ou log |

**Status:** v0.2 concluída e v0.3 quase concluída: busca textual no
armazenamento local concluída ([`docs/SEARCH.md`](docs/SEARCH.md)), páginas
de publicação e ponte RSS/Atom por autor concluídas
([`docs/PUBLICATIONS.md`](docs/PUBLICATIONS.md)), leitor móvel e leitura
offline concluídos ([`docs/MOBILE_AND_OFFLINE.md`](docs/MOBILE_AND_OFFLINE.md)).
Resta apenas a revisão de segurança independente na v0.3. Os primeiros itens
da v0.4 também estão prontos: gorjetas voluntárias ([`docs/TIPS.md`](docs/TIPS.md)),
publicações criptografadas opcionais ([`docs/ENCRYPTED_POSTS.md`](docs/ENCRYPTED_POSTS.md)),
exclusão local persistente e retratação pelo autor ([`docs/DELETION.md`](docs/DELETION.md)),
revogação/rotação de chaves ([`docs/REVOCATION.md`](docs/REVOCATION.md)) e
página pública de status da rede ([`docs/STATUS_PAGE.md`](docs/STATUS_PAGE.md)).

856 testes Python passando e build de produção do frontend aprovado. O
protocolo está implementado em Python e TypeScript, passou por revisão
adversarial interna e emulação multi-nó em uma única máquina
([`docs/EMULATION.md`](docs/EMULATION.md)). Ainda **não** passou por revisão
de segurança independente — veja [`ROADMAP.md`](ROADMAP.md).

**Limites honestos:** o CypherStack não protege contra comprometimento do
dispositivo final, fingerprinting de estilo de escrita ou um adversário
passivo global — e tráfego sem TLS é observável, então use TLS
([`docs/TLS.md`](docs/TLS.md)) ou Tor quando isso importar. Leia
[`docs/ANONYMITY.md`](docs/ANONYMITY.md) antes de depender do sistema em
cenários de alto risco.

## Contribua — em 3 passos

1. **Execute.** Siga a seção acima e rode a demonstração. Se algo falhar ou
   parecer confuso, já é uma issue útil.
2. **Escolha uma tarefa inicial.** Veja [`GOOD_FIRST_ISSUES.md`](GOOD_FIRST_ISSUES.md).
3. **Abra um pull request.** Uma mudança por PR, com testes incluídos. Regras
   completas em [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Segurança

Encontrou uma falha? Consulte [`SECURITY.md`](SECURITY.md) para reporte
responsável. Não abra issue pública para vulnerabilidades.

Para revisores independentes: [`docs/EXTERNAL_REVIEW.md`](docs/EXTERNAL_REVIEW.md)
reúne escopo, modelo de ameaças, lista de leitura, mapa do código e comandos
exatos de verificação.

## Releases

O ferramental de release é reproduzível e pronto para assinatura: cada
diretório de release gera um `manifest.json` com SHA-256 de cada arquivo,
assinado com a chave Ed25519 do mantenedor. Nenhuma release assinada existe
ainda — a cerimônia [`--init-key`](docs/INIT_KEY_CEREMONY.md) ainda precisa
ser executada. Detalhes completos em [`docs/RELEASES.md`](docs/RELEASES.md).

## Licença

MIT — veja [`LICENSE`](LICENSE).
