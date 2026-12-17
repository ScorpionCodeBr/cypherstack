/**
 * Every word the reader shows, in one place.
 *
 * Brazilian Portuguese is the default and the language the copy
 * is written in first: plain words for a writer or a reader, not
 * protocol vocabulary. "Identity" and "pseudonym", never a key
 * algorithm in the common path; the technical names live in the
 * Advanced section, where someone looking for them will find
 * them. English is the second language, selected explicitly and
 * remembered in this browser.
 *
 * No UI string lives outside this file. `{name}` placeholders are
 * filled by the caller; when a call passes `n: 1` and a
 * `<key>_one` entry exists, the singular form is used.
 */

export type Lang = 'pt' | 'en'

export const LANG_KEY = 'cypherstack.lang'

export function loadLang(storage: {
  getItem(k: string): string | null
}): Lang {
  try {
    return storage.getItem(LANG_KEY) === 'en' ? 'en' : 'pt'
  } catch {
    return 'pt'
  }
}

export function saveLang(
  storage: { setItem(k: string, v: string): void },
  lang: Lang,
): void {
  try {
    storage.setItem(LANG_KEY, lang)
  } catch {
    // A blocked storage means the choice applies for the session.
  }
}

const pt = {
  'brand.tagline': 'Publique sem pedir permissão',
  'brand.line':
    'Sem conta, sem empresa no meio, sem botão de apagar na mão de ninguém. Só você, seu pseudônimo e quem guarda cópias.',
  'nav.read': 'Ler',
  'nav.following': 'Seguindo',
  'nav.search': 'Busca',
  'nav.write': 'Escrever',
  'nav.network': 'Rede',
  'nav.identity': 'Identidade',
  'nav.you': 'Você',
  'nav.noIdentity': 'Sem identidade ainda',
  'nav.createIdentity': 'Criar identidade',
  'lang.label': 'Idioma',
  'common.cancel': 'Cancelar',
  'common.copy': 'Copiar',
  'common.copied': 'Copiado',
  'common.remove': 'Remover',
  'common.refresh': 'Atualizar',
  'common.close': 'Fechar aviso',
  'common.detail': 'Detalhe: {error}',

  'welcome.eyebrow': 'Bem-vindo ao CypherStack',
  'welcome.title': 'Suas ideias, publicadas por você. Sem pedir permissão a ninguém.',
  'welcome.body':
    'Aqui não há conta, senha nem empresa que possa derrubar o seu texto. Você escreve com um pseudônimo que só você controla, e os textos ficam guardados nos computadores de quem participa.',
  'welcome.point1.title': 'Nada sobre você é pedido',
  'welcome.point1.body': 'Sem nome, sem e-mail, sem cadastro. Sua identidade nasce neste computador.',
  'welcome.point2.title': 'Ninguém edita o que você assinou',
  'welcome.point2.body': 'Cada texto sai assinado por você. Quem guarda uma cópia pode conferir — não pode mudar.',
  'welcome.point3.title': 'Funciona aqui, mesmo offline',
  'welcome.point3.body': 'Escrever e ler o que já está neste computador não depende de internet.',
  'welcome.create': 'Criar minha identidade',
  'welcome.createHint': 'Um clique. Nada sai deste computador.',
  'welcome.justRead': 'Só quero ler por agora',
  'welcome.haveBackup': 'Já tenho uma chave de recuperação',
  'welcome.honest':
    'Sendo honesto desde o começo: ainda não existe uma rede viva de voluntários. Seus textos ficam neste computador até você se conectar com outros nós — e um texto que ninguém guarda pode sumir.',
  'welcome.doneTitle': 'Pronto. Você é {pseudonym}.',
  'welcome.doneBody':
    'É esse pseudônimo que assina os seus textos e que os leitores seguem. Ele não revela quem você é.',
  'welcome.backupTitle': 'Guarde sua chave de recuperação',
  'welcome.backupBody':
    'Esta chave é a única forma de voltar a ser {pseudonym} em outro computador. Não existe “esqueci minha senha”, porque não há ninguém com quem recuperar: se você perder a chave e este computador, o pseudônimo se perde junto. Guarde offline — num papel ou num gerenciador de senhas, nunca numa conversa.',
  'welcome.copyKey': 'Copiar chave',
  'welcome.keyCopied': 'Chave copiada',
  'welcome.writeFirst': 'Escrever meu primeiro texto',
  'welcome.read': 'Ir para a leitura',
  'welcome.savedNote': 'Você pode ver esta chave de novo depois, em Identidade.',

  'status.connecting': 'Abrindo sua biblioteca…',
  'status.connected': '{n} textos neste computador',
  'status.connected_one': '1 texto neste computador',
  'status.cacheExtra': ' · {n} só na cópia local',
  'status.locked': ' · {n} trancados',
  'status.locked_one': ' · 1 trancado',
  'status.offline':
    'Sem conexão com o nó — mostrando {n} textos já guardados aqui, de {date}',
  'status.offlineLocked': ' e {n} trancados',
  'status.offlineDemo':
    'Sem nó por aqui — mostrando {n} textos trancados guardados, de {date}. Os textos abertos abaixo são exemplos.',
  'status.demo': 'Textos de exemplo — nenhum nó respondeu por aqui ainda.',
  'status.hidden': ' · {n} retirados pelos autores ficaram escondidos',
  'status.hidden_one': ' · 1 retirado pelo autor ficou escondido',

  'read.title': 'Leitura',
  'read.sub': 'O que está guardado neste computador, do mais novo para o mais antigo.',
  'following.title': 'Seguindo',
  'following.sub': 'Só os autores que você escolheu acompanhar. A lista mora neste computador; ninguém fica sabendo.',
  'search.title': 'Busca',
  'search.sub': 'A busca acontece aqui, nos textos que você já tem. Nenhum servidor é consultado.',
  'search.placeholder': 'Palavras, “frase exata” ou começo*',
  'search.label': 'Buscar nos textos guardados',
  'search.results': '{n} resultados para “{query}”',
  'search.results_one': '1 resultado para “{query}”',
  'count.texts': '{n} textos',
  'count.texts_one': '1 texto',
  'count.locked': '{n} trancados',
  'count.locked_one': '1 trancado',
  'count.follows': '{n} autores seguidos',
  'count.follows_one': '1 autor seguido',
  'count.blocked': '{n} bloqueados',
  'count.blocked_one': '1 bloqueado',
  'read.back': '← Voltar',
  'empty.searchTitle': 'Nada encontrado para “{query}”',
  'empty.searchBody':
    'A busca cobre só os textos que já estão neste computador. Tente menos palavras, uma “frase exata” ou o começo de uma palavra, como liberd*.',
  'empty.searchClear': 'Limpar a busca',
  'empty.searchStartTitle': 'O que você procura?',
  'empty.searchStartBody': 'Digite acima. Você pode buscar por palavras soltas, por uma frase entre aspas ou pelo começo de uma palavra.',
  'empty.followingTitle': 'Você ainda não segue ninguém por aqui',
  'empty.followingBody':
    'Quando um texto valer a pena, toque em “Seguir” no nome do autor. Os textos dele passam a aparecer nesta página — e só você sabe disso.',
  'empty.followingAction': 'Ver todos os textos',
  'empty.readTitle': 'Ainda não há textos neste computador',
  'empty.readBody':
    'É o começo de tudo: ainda não existe uma rede viva de voluntários, então nada chega sozinho. Escreva o primeiro texto, ou conecte-se a um nó de alguém que você conhece para trazer os textos de lá.',
  'empty.readWrite': 'Escrever o primeiro texto',
  'empty.readNetwork': 'Conectar com outros nós',
  'locked.title': 'Textos trancados',
  'locked.sub':
    'O conteúdo é cifrado: quem guarda vê só o envelope. O autor vende ou entrega a chave pelo canal dele, e abrir acontece aqui, neste computador — a chave não é enviada a ninguém.',
  'locked.badge': 'Trancado',
  'locked.body':
    'Só quem tem a chave deste texto consegue ler. O título é público; o resto, não.',
  'locked.placeholder': 'Cole a chave deste texto…',
  'locked.unlock': 'Abrir aqui',
  'locked.lockAgain': 'Trancar de novo',
  'locked.failed': 'Não abriu — a chave está errada ou o envelope foi adulterado.',
  'post.technical': 'Identificação do texto (CID)',

  'meta.valid': 'Assinatura conferida',
  'meta.invalid': 'Assinatura NÃO confere',
  'meta.verifying': 'Conferindo…',
  'meta.own': 'Seu texto',
  'meta.follow': 'Seguir',
  'meta.following': 'Seguindo',
  'meta.block': 'Bloquear autor',
  'meta.tip': 'Apoiar o autor',
  'meta.hideTips': 'Esconder apoio',
  'tips.loading': 'Procurando…',
  'tips.none': 'Este autor não publicou endereços de apoio aqui.',
  'tips.retracted':
    'Este autor retirou os endereços de apoio — não envie nada para endereços que ele publicou antes.',
  'tips.voluntary':
    'Apoio voluntário, direto ao autor, sem plataforma e sem corte. Confira o endereço inteiro antes de enviar: pagamento para o endereço errado não volta.',
  'tips.unverified':
    'O nó devolveu endereços que não conferem com a assinatura deste autor — nada é mostrado a partir disso.',
  'tips.loadFailed': 'Não foi possível carregar os endereços de apoio agora.',
  'tips.copyFailed': 'Não copiou — selecione o endereço manualmente.',

  'retract.busy': 'Assinando e publicando…',
  'retract.confirm': 'Assinar e publicar a retirada',
  'retract.locked': 'Retirar este texto trancado',
  'retract.post': 'Retirar este texto',
  'retract.warning':
    'Quem conferir a retirada para de servir este texto e passa o aviso adiante. Cópias já baixadas não são apagadas{locked}, e a retirada não pode ser desfeita.',
  'retract.warningLocked': ', e uma chave já entregue continua abrindo essas cópias',

  'banner.committed':
    'Este autor já se comprometeu com um pseudônimo sucessor (só a impressão dele foi publicada). A identidade atual continua valendo.',
  'banner.rotatedTitle': 'Esta identidade foi aposentada e substituída.',
  'banner.rotatedBody': 'O sucessor é {successor}.',
  'banner.committedRotation':
    ' A troca combina com o compromisso que o autor tinha publicado antes.',
  'banner.uncommittedRotation':
    ' A troca não combina com nenhum compromisso anterior: qualquer pessoa com a chave antiga poderia ter assinado isso, então confirme o sucessor por outro canal antes de confiar.',
  'banner.staysReadable':
    'Os textos antigos continuam legíveis — aposentar uma identidade não apaga nada, e as datas são as que o autor declarou. Seguir o sucessor é escolha sua; nada é transferido sozinho.',
  'banner.followSuccessor': 'Seguir o sucessor',
  'banner.followingSuccessor': 'Seguindo o sucessor',
  'banner.revokedTitle': 'Esta identidade foi aposentada.',
  'banner.revokedBody':
    'Nenhum sucessor foi indicado. Qualquer pessoa com a chave poderia ter assinado a aposentadoria, então desconfie de textos novos com este pseudônimo. Os textos continuam legíveis, e as datas são as que o autor declarou.',

  'write.title': 'Escrever',
  'write.sub':
    'Seu texto é assinado aqui, com a sua identidade, antes de sair. Quem guardar uma cópia pode conferir que é seu — não pode editar. Não há editor, fila de revisão nem botão de apagar na mão de terceiros.',
  'write.draftRestored': 'Recuperamos o rascunho que estava neste computador. ',
  'write.draft':
    'O rascunho é salvo só aqui, nunca é enviado a ninguém, e sobrevive a fechar e abrir o programa. Ele some quando a publicação é confirmada, quando você esvazia os campos ou quando os dados locais são apagados.',
  'write.limits':
    'Limite honesto: ainda não há uma rede viva de voluntários. Publicado, o texto fica guardado neste computador até você se conectar com outros nós. Um texto que nenhum outro computador guarda pode sumir com este aqui.',
  'write.noIdentityTitle': 'Falta só a sua identidade',
  'write.noIdentityBody':
    'Um clique cria o seu pseudônimo, sem pedir nada sobre você. Aí é só escrever.',
  'write.titleLabel': 'Título',
  'write.titlePlaceholder': 'Ideias não são crimes',
  'write.titleCount': '{n} de {max} letras',
  'write.titleOver': ' — passou do limite; encurte o título para publicar.',
  'write.bodyLabel': 'Texto',
  'write.bodyHint': 'Aceita Markdown: **negrito**, ## título, > citação.',
  'write.bodyPlaceholder': 'Escreva livremente.\n\nSeu pseudônimo é a sua assinatura.',
  'write.bodyCount': '{n} de {max} bytes{kind}',
  'write.bodyKind': ' (256 KiB)',
  'write.bodyKindEncrypted': ' cifrados (cerca de 1 MiB de texto)',
  'write.bodyOver': ' — passou do limite; encurte o texto para publicar.',
  'write.tagsLabel': 'Assuntos',
  'write.tagsHint': 'Separados por vírgula.',
  'write.tagsPlaceholder': 'liberdade, ensaio',
  'write.tagsCount': '{n} de {max} assuntos, cada um com até {chars} letras, sem repetir',
  'write.tagsOver': ' — passou do limite; ajuste os assuntos para publicar.',
  'write.tagsDup': ' — há um assunto repetido; tire a repetição para publicar.',
  'write.encrypt': 'Trancar este texto — só lê quem tiver a chave',
  'write.encryptBody':
    'O texto é cifrado neste computador, com uma chave nova, antes de qualquer coisa sair. Título e assuntos ficam públicos, como vitrine. A chave aparece uma única vez depois de publicar: guarde, e venda ou entregue pelo seu canal. Ninguém fiscaliza esse cadeado e ninguém vê a chave — se ela se perder, o texto fica ilegível para sempre.',
  'write.publish': 'Assinar e publicar',
  'write.publishing': 'Assinando, publicando e conferindo…',
  'write.overLimit': 'Há um limite estourado acima — nada sai até caber.',
  'write.as': 'como {pseudonym}',
  'write.preview': 'Como vai ficar',
  'write.keyTitle': 'Guarde esta chave agora — ela aparece uma única vez.',
  'write.keyBody':
    'É a única cópia. Ela nunca foi enviada ao nó e não fica guardada em lugar nenhum. Venda ou entregue pelo seu canal: quem tiver a chave lê o texto, quem não tiver não lê — nem quem guarda o envelope.',
  'write.copyKey': 'Copiar chave',
  'write.keyCopied': 'Chave copiada',
  'write.hideKey': 'Já guardei — esconder',

  'tipsForm.title': 'Receber apoio dos leitores',
  'tipsForm.body':
    'Opcional. Publique os endereços de pagamento em que os leitores podem apoiar você — assinados pela sua identidade, sem processador e sem corte. A assinatura prova que os endereços saíram da sua chave; não prova que o endereço é seu, e os leitores são avisados a conferir tudo antes de enviar. Publicar de novo substitui a lista anterior. Para parar de vez, retire os endereços: isso publica uma lista vazia assinada, e quem a receber é avisado a não enviar para os antigos.',
  'tipsForm.address': 'Endereço de pagamento',
  'tipsForm.label': 'Rótulo (opcional)',
  'tipsForm.add': 'Adicionar endereço',
  'tipsForm.publish': 'Assinar e publicar endereços',
  'tipsForm.publishing': 'Assinando e publicando…',
  'tipsForm.count': '{n} endereços',
  'tipsForm.count_one': '1 endereço',
  'tipsForm.retract': 'Retirar todos os endereços…',
  'tipsForm.retractConfirm': 'Confirmar: retirar todos',
  'tipsForm.retractWarningTitle': 'Isso publica uma lista vazia assinada.',
  'tipsForm.retractWarning':
    'Quem a guardar para de mostrar os endereços antigos e avisa os leitores a não enviar para eles. Você pode publicar endereços novos depois; nós que nunca sincronizam podem continuar mostrando os antigos.',

  'revoke.title': 'Se um dia a sua chave vazar',
  'revoke.body':
    'Aposentar a identidade é como você avisa os leitores: “aquela chave não sou mais eu”. A forma forte é planejada antes: crie uma identidade sucessora offline, guarde a chave dela e publique agora um compromisso — só a impressão do sucessor aparece. Sem compromisso prévio, qualquer pessoa com a sua chave poderia assinar a troca, e os leitores são avisados a confirmar por outro canal. Aposentar é definitivo, não apaga os textos (eles ganham um aviso), e seguidores, apoios e reputação não passam sozinhos para o sucessor.',
  'revoke.current': 'Situação atual desta identidade: {state}{seq}. O próximo aviso precisa de um número maior.',
  'revoke.seqSuffix': ' (aviso nº {seq})',
  'revoke.successorPlaceholder': 'Chave PÚBLICA do sucessor — nunca a chave de recuperação',
  'revoke.seq': 'Nº do aviso',
  'revoke.hint':
    'O número cresce a cada aviso desta identidade (o primeiro é 1). Cole aqui só a chave pública do sucessor. Para aposentar sem sucessor, deixe o campo vazio.',
  'revoke.commit': 'Assinar e publicar o compromisso',
  'revoke.rotate': 'Aposentar e passar para o sucessor…',
  'revoke.retire': 'Aposentar esta identidade, sem sucessor…',
  'revoke.rotateConfirm': 'Confirmar: aposentar e trocar — definitivo',
  'revoke.retireConfirm': 'Confirmar: aposentar sem sucessor — definitivo',
  'revoke.warningTitle': 'Última conferência antes de virar definitivo.',
  'revoke.warning':
    'Tenha certeza de que a chave de recuperação do sucessor está guardada offline e de que você consegue usá-la — apontar para uma identidade perdida leva os leitores a um beco sem saída. Depois, publique como o sucessor; esta identidade fica aposentada para sempre, e quem tiver a chave antiga ainda consegue assinar textos que aparecerão com o aviso.',

  'identity.title': 'Sua identidade',
  'identity.sub':
    'Um pseudônimo criado neste computador. É ele que assina os seus textos e que os leitores seguem. A chave que prova que é você nunca sai daqui — e não há conta para suspender, porque não há conta.',
  'identity.pseudonym': 'Pseudônimo',
  'identity.fingerprint': 'Impressão curta',
  'identity.backupTitle': 'Chave de recuperação',
  'identity.backupBody':
    'Quem tiver esta chave publica como você. Guarde offline — num papel ou num gerenciador de senhas, nunca numa conversa. Se ela se perder junto com este computador, o pseudônimo se perde: não há “esqueci minha senha”, porque não há ninguém com quem recuperar.',
  'identity.copyKey': 'Copiar chave',
  'identity.forget': 'Esquecer esta identidade aqui…',
  'identity.forgetConfirm': 'Confirmar: esquecer — definitivo sem a chave guardada',
  'identity.forgetWarningTitle': 'Última conferência.',
  'identity.forgetWarning':
    'Isso apaga a chave deste computador. Sem a chave guardada offline, {pseudonym} some para sempre. Os textos já publicados continuam onde estiverem guardados.',
  'identity.create': 'Criar minha identidade anônima',
  'identity.noneTitle': 'Você ainda não tem uma identidade',
  'identity.noneBody': 'Um clique, nada pedido sobre você, nada sai deste computador.',
  'identity.importTitle': 'Voltar com uma identidade que já é sua',
  'identity.importBody':
    'Cole a chave de recuperação que você guardou (64 caracteres; chaves antigas de 128 também servem).',
  'identity.importReplaces':
    ' Isso substitui {pseudonym} neste computador — guarde a chave acima antes, se um dia quiser voltar.',
  'identity.importPlaceholder': 'Cole a chave de recuperação…',
  'identity.import': 'Usar esta identidade',
  'identity.importReplacing': 'Usar esta identidade (substitui a atual)…',
  'identity.importConfirm': 'Confirmar: substituir {pseudonym}',
  'identity.importWarning':
    'A chave atual será substituída neste computador. Sem ela guardada offline, {pseudonym} não pode ser recuperado aqui. Os textos publicados continuam onde estiverem.',

  'advanced.title': 'Avançado',
  'advanced.sub': 'Você não precisa de nada daqui para ler e escrever.',
  'advanced.nodeTitle': 'Nó que este programa usa',
  'advanced.nodeBody':
    'Normalmente é o nó embutido neste computador, na mesma origem do programa — nenhum endereço para digitar. Só mude se você sabe que quer falar com outro nó; o endereço escolhido fica guardado neste computador.',
  'advanced.nodeLabel': 'Endereço do nó',
  'advanced.nodeSave': 'Usar este nó',
  'advanced.nodeReset': 'Voltar ao nó deste computador',
  'advanced.nodeInvalid': 'Esse endereço não parece um nó válido. Nada foi mudado.',
  'advanced.nodeSaved': 'Pronto. O programa passou a falar com o nó escolhido.',
  'advanced.techTitle': 'Detalhes técnicos',
  'advanced.techBody':
    'A identidade é um par de chaves Ed25519 gerado localmente; a chave de recuperação é a semente de 32 bytes, em hexadecimal. Cada texto é endereçado pelo conteúdo (CID, um hash do documento assinado) e conferido aqui antes de ser mostrado: um nó pode deixar de servir um texto, mas não consegue forjar nem editar um.',
  'advanced.publicKey': 'Chave pública',
  'advanced.blockedTitle': 'Autores bloqueados',
  'advanced.blockedBody': '{n} autores bloqueados neste computador. Bloquear é só seu: não apaga nada para ninguém.',
  'advanced.blockedBody_one': '1 autor bloqueado neste computador. Bloquear é só seu: não apaga nada para ninguém.',
  'advanced.unblock': 'Desbloquear',

  'network.title': 'Rede',
  'network.sub':
    'Conectar com outros nós é como os textos viajam: os seus chegam a outras pessoas e os delas chegam aqui. Vem desligado, e só liga se você mandar.',
  'network.off': 'Desligada',
  'network.on': 'Ligada',
  'network.offBody': 'Nada entra, nada sai. Seus textos ficam neste computador.',
  'network.onBody': 'Este computador troca textos com os nós abaixo.',
  'network.warningTitle': 'Antes de ligar, entenda isto',
  'network.warning':
    'Conectar mostra o seu endereço IP aos nós com que você se conectar — é assim que a internet funciona. Como vem instalado, este programa conecta direto; esconder também o endereço exige uma VPN, ou o caminho técnico com Tor. Os seus textos continuam assinados só pelo pseudônimo: a rede vê um computador, não o seu nome.',
  'network.turnOn': 'Ligar a rede',
  'network.turnOff': 'Desligar',
  'network.switchLabel': 'Rede ligada ou desligada',
  'network.thisNode': 'Este nó',
  'network.postsHere': '{n} textos guardados aqui',
  'network.postsHere_one': '1 texto guardado aqui',
  'network.addTitle': 'Conectar com um nó',
  'network.addBody':
    'Cole o endereço de um nó voluntário alcançável que alguém compartilhou com você. Ainda não há lista pública de voluntários nem descoberta automática. Este programa instalado não é um nó público: dois programas em computadores diferentes se encontram por meio de um nó voluntário que os dois consigam alcançar.',
  'network.addPlaceholder': 'https://exemplo.org ou http://…:8777',
  'network.add': 'Adicionar nó',
  'network.peersTitle': 'Nós conectados',
  'network.noPeersTitle': 'Nenhum nó ainda',
  'network.noPeersBody':
    'Cole acima o endereço de um nó de alguém que você conhece. Sem outro computador guardando cópias, os seus textos vivem só aqui.',
  'network.syncNow': 'Sincronizar agora',
  'network.syncing': 'Sincronizando…',
  'network.lastSync': 'Última troca: {when}',
  'network.neverSynced': 'Ainda não trocou textos',
  'network.received': '{n} textos recebidos daqui',
  'network.received_one': '1 texto recebido daqui',
  'network.peerError': 'Último problema: {error}',
  'network.peerProblem.unreachable': 'esse nó não respondeu (pode estar desligado)',
  'network.peerProblem.timeout': 'esse nó demorou demais para responder',
  'network.peerProblem.unknown_host': 'esse endereço não foi encontrado',
  'network.peerProblem.bad_response': 'esse endereço respondeu algo que não é um nó do CypherStack',
  'network.peerProblem.http': 'esse nó recusou a troca (resposta {code})',
  'network.peerProblem.generic': 'a troca com esse nó não deu certo agora',
  'network.removePeer': 'Desconectar',
  'network.busy': 'Um momento…',
  'network.error.invalid_url': 'Esse endereço não parece válido. Confira se ele foi copiado inteiro, começando com http:// ou https://.',
  'network.error.self_peer': 'Esse é o endereço deste próprio computador. Cole o endereço de outro nó.',
  'network.error.network_off': 'A rede está desligada. Ligue a rede primeiro.',
  'network.error.unknown_peer': 'Esse nó não está na lista. Atualize a página e tente de novo.',
  'network.error.bad_action': 'O programa pediu algo que o nó não entendeu. Atualize e tente de novo.',
  'network.error.generic': 'Não deu certo agora. O nó deste computador não respondeu como o esperado — tente de novo em instantes.',
  'network.enabled': 'Rede ligada. Adicione um nó para começar a trocar textos.',
  'network.disabled': 'Rede desligada. Nada entra, nada sai.',
  'network.added': 'Nó adicionado.',
  'network.removed': 'Nó desconectado.',
  'network.synced': 'Sincronização pedida. Os textos novos aparecem em Ler.',

  'state.active': 'ativa',
  'state.committed': 'ativa, com sucessor comprometido',
  'state.rotated': 'aposentada e substituída',
  'state.revoked': 'aposentada',
  'network.addOff': 'Ligue a rede para adicionar um nó.',
  'footer':
    'CypherStack é um protocolo aberto, não uma empresa: sem servidor central, sem contas, sem derrubada global. A moderação é sua — siga e bloqueie aqui, no seu computador. Apoio direto ao autor, textos trancados com chave, aposentadoria de identidade e retirada pelo próprio autor já funcionam; cópias já baixadas nunca são apagadas à distância.',
  'footer.contribute': 'Código e contribuição',

  'notice.needIdentity': 'Crie uma identidade primeiro — é um clique, em Identidade.',
  'notice.idCreated': 'Identidade criada neste computador. Guarde a chave de recuperação.',
  'notice.idSession':
    'Identidade criada só para esta sessão: o computador recusou guardar a chave (armazenamento cheio ou bloqueado), então ela não sobrevive a fechar o programa. Guarde a chave agora.',
  'notice.forgetFailed':
    'Não foi possível apagar a chave deste computador (armazenamento bloqueado) — ela continua aqui. Apague os dados locais do programa para removê-la.',
  'notice.forgotten': 'Identidade esquecida aqui. A chave continua existindo onde você a guardou.',
  'notice.imported': 'Você voltou a ser {pseudonym}.',
  'notice.importedSession':
    'Você é {pseudonym} só nesta sessão: o computador recusou guardar a chave, então ela não sobrevive a fechar o programa. Mantenha a sua cópia guardada.',
  'notice.invalidKey': 'Essa chave não serve — confira se ela foi copiada inteira (64 caracteres).',
  'notice.needTitleBody': 'Um texto precisa de título e de conteúdo.',
  'notice.titleLimit':
    'Não publicado: o título tem {n} letras e o limite é {max}. Encurte — o rascunho está intacto.',
  'notice.bodyLimit':
    'Não publicado: o texto tem {n} bytes e o limite é {max}{kind}. Encurte — o rascunho está intacto.',
  'notice.tagsLimit':
    'Não publicado: no máximo {max} assuntos, cada um com até {chars} letras. Ajuste — o rascunho está intacto.',
  'notice.tagsDup': 'Não publicado: há um assunto repetido. Tire a repetição — o rascunho está intacto.',
  'notice.encPublished':
    'Texto trancado publicado e conferido no nó. Guarde a chave abaixo agora: ela aparece uma vez e nunca foi enviada a ninguém.',
  'notice.encNoNode':
    'Não publicado: nenhum nó respondeu. O rascunho continua abaixo — tente de novo quando o nó estiver de pé. A chave abaixo abre só esta tentativa não confirmada; publicar de novo cria um envelope novo, com chave nova.',
  'notice.encRefused':
    'Não publicado: o nó recusou ({error}). O rascunho continua abaixo. A chave abaixo abre só esta tentativa não confirmada; publicar de novo cria uma chave nova.',
  'notice.encNotHeld':
    'Não publicado: o nó respondeu, mas não guardou o envelope — política local dele (cota contra spam, lista de recusa ou limpeza). O rascunho continua abaixo; tente outro nó ou espere a janela da cota. A chave abaixo abre só esta tentativa.',
  'notice.published':
    'Publicado e conferido no nó. Sem outros nós conectados, ele pode estar só neste computador — conecte-se em Rede para ele viajar.',
  'notice.pubNoNode':
    'Não publicado: nenhum nó respondeu. O rascunho continua abaixo — tente de novo quando o nó estiver de pé.',
  'notice.pubRefused': 'Não publicado: o nó recusou ({error}). O rascunho continua abaixo.',
  'notice.pubNotHeld':
    'Não publicado: o nó respondeu, mas não guardou o texto — política local dele (cota contra spam, lista de recusa ou limpeza). O rascunho continua abaixo; tente outro nó ou espere a janela da cota.',
  'notice.publishFailed': 'Não publicado. O rascunho continua abaixo. Detalhe: {error}',
  'notice.copyKeyFailed': 'Não copiou — selecione a chave manualmente.',
  'notice.tipRejected': 'Endereço recusado: {error}',
  'notice.tipsPublished':
    'Endereços publicados — os leitores já podem apoiar {pseudonym} diretamente, sem plataforma e sem corte.',
  'notice.tipsUnconfirmed':
    'Assinado aqui, mas o nó não confirmou guardar a lista (fora do ar, ou já tem uma mais nova). Ainda não foi publicado; tente quando um nó responder.',
  'notice.tipsRetracted':
    'Endereços retirados — o nó agora serve a sua lista vazia assinada, e os leitores são avisados a não enviar para os antigos. Nós que nunca sincronizam podem continuar mostrando os velhos.',
  'notice.tipsRetractUnconfirmed':
    'Assinado aqui, mas o nó não confirmou a retirada (fora do ar, antigo demais, ou já tem algo mais novo) — os endereços antigos podem continuar aparecendo. Tente quando um nó atual responder.',
  'notice.seqInvalid': 'O número do aviso precisa ser inteiro, a partir de 1, e maior que qualquer um já usado nesta identidade.',
  'notice.commitOk':
    'Compromisso publicado (aviso nº {seq}). Só a impressão do sucessor apareceu. Guarde a chave do sucessor offline — sem ela, uma troca futura aponta para uma identidade morta.',
  'notice.statementUnconfirmed':
    'Assinado aqui, mas o nó não confirmou guardar exatamente este aviso — pode estar fora do ar, ou já ter um aviso mais novo. Confira se o número é maior que os anteriores e tente quando um nó responder.',
  'notice.commitRejected': 'Compromisso recusado: {error}',
  'notice.revokedRotated':
    'Identidade aposentada e substituída (aviso nº {seq}). Os leitores verão o aviso e poderão seguir o sucessor — seguidores não passam sozinhos. Publique como o sucessor a partir de agora.',
  'notice.revoked': 'Identidade aposentada, sem sucessor (aviso nº {seq}). Isso não pode ser desfeito.',
  'notice.revokeRejected': 'Aposentadoria recusada: {error}',
  'notice.retractOkLocked':
    'Retirada publicada e conferida. Quem a verificar para de servir o texto trancado e passa o aviso adiante — cópias já baixadas não somem, uma chave já entregue continua abrindo essas cópias, e um nó antigo pode continuar servindo.',
  'notice.retractOk':
    'Retirada publicada e conferida. Quem a verificar para de servir o texto e passa o aviso adiante — cópias já baixadas ou arquivadas não somem, e um nó pode recusar retiradas.',
  'notice.retractUnconfirmed':
    'Assinado aqui, mas o nó não confirmou guardar a sua retirada — pode estar fora do ar, ser antigo, ou guardar a tentativa de um estranho, que não retira nada. O texto pode continuar sendo servido; tente outro nó.',
  'notice.retractRejected': 'Retirada recusada: {error}',
  'notice.invalidInput': 'entrada inválida',
  'notice.signFailed': 'não foi possível assinar o texto',
} as const

export type MessageKey = keyof typeof pt

const en: Record<MessageKey, string> = {
  'brand.tagline': 'Publish without asking permission',
  'brand.line':
    'No account, no company in the middle, no delete button in anyone else’s hand. Just you, your pseudonym, and whoever keeps copies.',
  'nav.read': 'Read',
  'nav.following': 'Following',
  'nav.search': 'Search',
  'nav.write': 'Write',
  'nav.network': 'Network',
  'nav.identity': 'Identity',
  'nav.you': 'You',
  'nav.noIdentity': 'No identity yet',
  'nav.createIdentity': 'Create identity',
  'lang.label': 'Language',
  'common.cancel': 'Cancel',
  'common.copy': 'Copy',
  'common.copied': 'Copied',
  'common.remove': 'Remove',
  'common.refresh': 'Refresh',
  'common.close': 'Dismiss',
  'common.detail': 'Detail: {error}',

  'welcome.eyebrow': 'Welcome to CypherStack',
  'welcome.title': 'Your ideas, published by you. Without asking anyone’s permission.',
  'welcome.body':
    'There is no account, no password, and no company that can take your text down. You write under a pseudonym only you control, and texts live on the computers of the people taking part.',
  'welcome.point1.title': 'Nothing about you is asked',
  'welcome.point1.body': 'No name, no e-mail, no sign-up. Your identity is born on this computer.',
  'welcome.point2.title': 'Nobody edits what you signed',
  'welcome.point2.body': 'Every text leaves signed by you. Whoever keeps a copy can verify it — not change it.',
  'welcome.point3.title': 'It works here, even offline',
  'welcome.point3.body': 'Writing, and reading what is already on this computer, needs no internet.',
  'welcome.create': 'Create my identity',
  'welcome.createHint': 'One click. Nothing leaves this computer.',
  'welcome.justRead': 'I just want to read for now',
  'welcome.haveBackup': 'I already have a recovery key',
  'welcome.honest':
    'Honest from the start: there is no living volunteer network yet. Your texts stay on this computer until you connect with other nodes — and a text nobody keeps can disappear.',
  'welcome.doneTitle': 'Done. You are {pseudonym}.',
  'welcome.doneBody':
    'That pseudonym signs your texts and is what readers follow. It reveals nothing about who you are.',
  'welcome.backupTitle': 'Keep your recovery key',
  'welcome.backupBody':
    'This key is the only way to be {pseudonym} again on another computer. There is no “forgot my password”, because there is nobody to recover it with: lose the key and this computer, and the pseudonym goes too. Keep it offline — on paper or in a password manager, never in a chat.',
  'welcome.copyKey': 'Copy key',
  'welcome.keyCopied': 'Key copied',
  'welcome.writeFirst': 'Write my first text',
  'welcome.read': 'Go to reading',
  'welcome.savedNote': 'You can see this key again later, under Identity.',

  'status.connecting': 'Opening your library…',
  'status.connected': '{n} texts on this computer',
  'status.connected_one': '1 text on this computer',
  'status.cacheExtra': ' · {n} only in the local copy',
  'status.locked': ' · {n} locked',
  'status.locked_one': ' · 1 locked',
  'status.offline': 'No node answered — showing {n} texts already kept here, from {date}',
  'status.offlineLocked': ' and {n} locked',
  'status.offlineDemo':
    'No node here — showing {n} kept locked texts, from {date}. The open texts below are examples.',
  'status.demo': 'Example texts — no node has answered here yet.',
  'status.hidden': ' · {n} withdrawn by their authors stayed hidden',
  'status.hidden_one': ' · 1 withdrawn by its author stayed hidden',

  'read.title': 'Reading',
  'read.sub': 'What is kept on this computer, newest first.',
  'following.title': 'Following',
  'following.sub': 'Only the authors you chose to follow. The list lives on this computer; nobody finds out.',
  'search.title': 'Search',
  'search.sub': 'Search happens here, in the texts you already have. No server is asked.',
  'search.placeholder': 'Words, “exact phrase”, or prefix*',
  'search.label': 'Search the texts kept here',
  'search.results': '{n} results for “{query}”',
  'search.results_one': '1 result for “{query}”',
  'count.texts': '{n} texts',
  'count.texts_one': '1 text',
  'count.locked': '{n} locked',
  'count.locked_one': '1 locked',
  'count.follows': '{n} authors followed',
  'count.follows_one': '1 author followed',
  'count.blocked': '{n} blocked',
  'count.blocked_one': '1 blocked',
  'read.back': '← Back',
  'empty.searchTitle': 'Nothing found for “{query}”',
  'empty.searchBody':
    'Search covers only the texts already on this computer. Try fewer words, an “exact phrase”, or the start of a word, like freed*.',
  'empty.searchClear': 'Clear the search',
  'empty.searchStartTitle': 'What are you looking for?',
  'empty.searchStartBody': 'Type above: loose words, a phrase in quotes, or the start of a word.',
  'empty.followingTitle': 'You follow nobody here yet',
  'empty.followingBody':
    'When a text is worth it, tap “Follow” by the author’s name. Their texts will appear on this page — and only you know.',
  'empty.followingAction': 'See every text',
  'empty.readTitle': 'No texts on this computer yet',
  'empty.readBody':
    'This is the very beginning: there is no living volunteer network yet, so nothing arrives on its own. Write the first text, or connect to a node belonging to someone you know and bring its texts here.',
  'empty.readWrite': 'Write the first text',
  'empty.readNetwork': 'Connect with other nodes',
  'locked.title': 'Locked texts',
  'locked.sub':
    'The content is encrypted: whoever keeps it sees only the envelope. The author sells or hands over the key through their own channel, and opening happens here — the key is sent to nobody.',
  'locked.badge': 'Locked',
  'locked.body': 'Only whoever holds this text’s key can read it. The title is public; the rest is not.',
  'locked.placeholder': 'Paste this text’s key…',
  'locked.unlock': 'Open it here',
  'locked.lockAgain': 'Lock again',
  'locked.failed': 'It did not open — the key is wrong, or the envelope was tampered with.',
  'post.technical': 'Text identifier (CID)',

  'meta.valid': 'Signature verified',
  'meta.invalid': 'Signature does NOT verify',
  'meta.verifying': 'Verifying…',
  'meta.own': 'Your text',
  'meta.follow': 'Follow',
  'meta.following': 'Following',
  'meta.block': 'Block author',
  'meta.tip': 'Support the author',
  'meta.hideTips': 'Hide support',
  'tips.loading': 'Looking…',
  'tips.none': 'This author has published no support addresses here.',
  'tips.retracted': 'This author withdrew their support addresses — send nothing to addresses they published before.',
  'tips.voluntary':
    'Voluntary support, straight to the author, no platform and no cut. Check the whole address before sending: a payment to the wrong address does not come back.',
  'tips.unverified': 'The node returned addresses that do not verify against this author’s signature — nothing is shown from it.',
  'tips.loadFailed': 'The support addresses could not be loaded now.',
  'tips.copyFailed': 'Copy failed — select the address manually.',

  'retract.busy': 'Signing and publishing…',
  'retract.confirm': 'Sign and publish the withdrawal',
  'retract.locked': 'Withdraw this locked text',
  'retract.post': 'Withdraw this text',
  'retract.warning':
    'Whoever verifies the withdrawal stops serving this text and passes the notice on. Copies already downloaded are not erased{locked}, and the withdrawal cannot be undone.',
  'retract.warningLocked': ', and a key already handed over still opens those copies',

  'banner.committed':
    'This author has committed to a successor pseudonym (only its fingerprint was published). The current identity still stands.',
  'banner.rotatedTitle': 'This identity was retired and replaced.',
  'banner.rotatedBody': 'The successor is {successor}.',
  'banner.committedRotation': ' The change matches the commitment the author published earlier.',
  'banner.uncommittedRotation':
    ' The change matches no earlier commitment: anyone holding the old key could have signed it, so confirm the successor through another channel before trusting it.',
  'banner.staysReadable':
    'Old texts stay readable — retiring an identity erases nothing, and dates are what the author declared. Following the successor is your choice; nothing transfers on its own.',
  'banner.followSuccessor': 'Follow the successor',
  'banner.followingSuccessor': 'Following the successor',
  'banner.revokedTitle': 'This identity was retired.',
  'banner.revokedBody':
    'No successor was named. Anyone holding the key could have signed the retirement, so distrust new texts under this pseudonym. Texts stay readable, and dates are what the author declared.',

  'write.title': 'Write',
  'write.sub':
    'Your text is signed here, with your identity, before it leaves. Whoever keeps a copy can verify it is yours — not edit it. There is no editor, no review queue, and no delete button in third hands.',
  'write.draftRestored': 'We recovered the draft that was on this computer. ',
  'write.draft':
    'The draft is saved only here, never sent to anyone, and survives closing and reopening the program. It goes away when publishing is confirmed, when you empty the fields, or when local data is erased.',
  'write.limits':
    'Honest limit: there is no living volunteer network yet. Once published, the text is kept on this computer until you connect with other nodes. A text no other computer keeps can disappear with this one.',
  'write.noIdentityTitle': 'All that is missing is your identity',
  'write.noIdentityBody': 'One click creates your pseudonym, asking nothing about you. Then just write.',
  'write.titleLabel': 'Title',
  'write.titlePlaceholder': 'Ideas are not crimes',
  'write.titleCount': '{n} of {max} characters',
  'write.titleOver': ' — over the limit; shorten the title to publish.',
  'write.bodyLabel': 'Text',
  'write.bodyHint': 'Markdown works: **bold**, ## heading, > quote.',
  'write.bodyPlaceholder': 'Write freely.\n\nYour pseudonym is your byline.',
  'write.bodyCount': '{n} of {max} bytes{kind}',
  'write.bodyKind': ' (256 KiB)',
  'write.bodyKindEncrypted': ' encrypted (about 1 MiB of text)',
  'write.bodyOver': ' — over the limit; shorten the text to publish.',
  'write.tagsLabel': 'Topics',
  'write.tagsHint': 'Separated by commas.',
  'write.tagsPlaceholder': 'freedom, essay',
  'write.tagsCount': '{n} of {max} topics, each up to {chars} characters, no repeats',
  'write.tagsOver': ' — over the limit; fix the topics to publish.',
  'write.tagsDup': ' — a topic is repeated; remove it to publish.',
  'write.encrypt': 'Lock this text — only key-holders can read it',
  'write.encryptBody':
    'The text is encrypted on this computer, with a fresh key, before anything leaves. Title and topics stay public, as a shop window. The key appears once after publishing: keep it, then sell or hand it over through your own channel. Nobody polices this lock and nobody sees the key — lose it and the text is unreadable forever.',
  'write.publish': 'Sign and publish',
  'write.publishing': 'Signing, publishing and verifying…',
  'write.overLimit': 'A limit above is exceeded — nothing leaves until it fits.',
  'write.as': 'as {pseudonym}',
  'write.preview': 'How it will look',
  'write.keyTitle': 'Keep this key now — it appears only once.',
  'write.keyBody':
    'It is the only copy. It was never sent to the node and is stored nowhere. Sell or hand it over through your own channel: whoever holds it reads the text, whoever does not, does not — not even whoever keeps the envelope.',
  'write.copyKey': 'Copy key',
  'write.keyCopied': 'Key copied',
  'write.hideKey': 'I kept it — hide',

  'tipsForm.title': 'Receive support from readers',
  'tipsForm.body':
    'Optional. Publish the payment addresses readers can support you at — signed by your identity, no processor and no cut. The signature proves the addresses came from your key; it does not prove the address is yours, and readers are told to check everything before sending. Publishing again replaces the previous list. To stop for good, withdraw the addresses: that publishes a signed empty list, and whoever receives it is told not to send to the old ones.',
  'tipsForm.address': 'Payment address',
  'tipsForm.label': 'Label (optional)',
  'tipsForm.add': 'Add address',
  'tipsForm.publish': 'Sign and publish addresses',
  'tipsForm.publishing': 'Signing and publishing…',
  'tipsForm.count': '{n} addresses',
  'tipsForm.count_one': '1 address',
  'tipsForm.retract': 'Withdraw every address…',
  'tipsForm.retractConfirm': 'Confirm: withdraw them all',
  'tipsForm.retractWarningTitle': 'This publishes a signed empty list.',
  'tipsForm.retractWarning':
    'Whoever keeps it stops showing the old addresses and tells readers not to send to them. You can publish new addresses later; nodes that never sync may keep showing the old ones.',

  'revoke.title': 'If your key ever leaks',
  'revoke.body':
    'Retiring the identity is how you tell readers: “that key is no longer me”. The strong form is planned ahead: create a successor identity offline, keep its key, and publish a commitment now — only the successor’s fingerprint appears. Without a prior commitment, anyone holding your key could sign the change, and readers are told to confirm through another channel. Retiring is final, erases no texts (they gain a notice), and followers, support and reputation do not move to the successor on their own.',
  'revoke.current': 'Current state of this identity: {state}{seq}. The next notice needs a higher number.',
  'revoke.seqSuffix': ' (notice no. {seq})',
  'revoke.successorPlaceholder': 'Successor’s PUBLIC key — never a recovery key',
  'revoke.seq': 'Notice no.',
  'revoke.hint':
    'The number grows with every notice from this identity (the first is 1). Paste only the successor’s public key here. To retire with no successor, leave the field empty.',
  'revoke.commit': 'Sign and publish the commitment',
  'revoke.rotate': 'Retire and hand over to the successor…',
  'revoke.retire': 'Retire this identity, no successor…',
  'revoke.rotateConfirm': 'Confirm: retire and change — final',
  'revoke.retireConfirm': 'Confirm: retire with no successor — final',
  'revoke.warningTitle': 'Last check before this becomes final.',
  'revoke.warning':
    'Make sure the successor’s recovery key is kept offline and that you can use it — pointing to a lost identity leads readers to a dead end. Afterwards, publish as the successor; this identity stays retired forever, and whoever holds the old key can still sign texts that will appear with the notice.',

  'identity.title': 'Your identity',
  'identity.sub':
    'A pseudonym created on this computer. It signs your texts and is what readers follow. The key that proves it is you never leaves here — and there is no account to suspend, because there is no account.',
  'identity.pseudonym': 'Pseudonym',
  'identity.fingerprint': 'Short fingerprint',
  'identity.backupTitle': 'Recovery key',
  'identity.backupBody':
    'Whoever holds this key publishes as you. Keep it offline — on paper or in a password manager, never in a chat. If it is lost together with this computer, the pseudonym is lost: there is no “forgot my password”, because there is nobody to recover it with.',
  'identity.copyKey': 'Copy key',
  'identity.forget': 'Forget this identity here…',
  'identity.forgetConfirm': 'Confirm: forget — final without the kept key',
  'identity.forgetWarningTitle': 'Last check.',
  'identity.forgetWarning':
    'This erases the key from this computer. Without the key kept offline, {pseudonym} is gone forever. Texts already published stay wherever they are kept.',
  'identity.create': 'Create my anonymous identity',
  'identity.noneTitle': 'You have no identity yet',
  'identity.noneBody': 'One click, nothing asked about you, nothing leaves this computer.',
  'identity.importTitle': 'Come back with an identity that is already yours',
  'identity.importBody': 'Paste the recovery key you kept (64 characters; old 128-character keys work too).',
  'identity.importReplaces': ' This replaces {pseudonym} on this computer — keep the key above first, in case you ever want it back.',
  'identity.importPlaceholder': 'Paste the recovery key…',
  'identity.import': 'Use this identity',
  'identity.importReplacing': 'Use this identity (replaces the current one)…',
  'identity.importConfirm': 'Confirm: replace {pseudonym}',
  'identity.importWarning':
    'The current key will be replaced on this computer. Without it kept offline, {pseudonym} cannot be recovered here. Published texts stay wherever they are.',

  'advanced.title': 'Advanced',
  'advanced.sub': 'You need nothing from here to read and write.',
  'advanced.nodeTitle': 'Node this program uses',
  'advanced.nodeBody':
    'Normally the node embedded in this computer, at the program’s own origin — no address to type. Change it only if you know you want to talk to another node; the chosen address is remembered here.',
  'advanced.nodeLabel': 'Node address',
  'advanced.nodeSave': 'Use this node',
  'advanced.nodeReset': 'Back to this computer’s node',
  'advanced.nodeInvalid': 'That address does not look like a valid node. Nothing was changed.',
  'advanced.nodeSaved': 'Done. The program now talks to the chosen node.',
  'advanced.techTitle': 'Technical details',
  'advanced.techBody':
    'The identity is an Ed25519 keypair generated locally; the recovery key is the 32-byte seed, in hex. Every text is content-addressed (CID, a hash of the signed document) and verified here before it is shown: a node can stop serving a text, but it cannot forge or edit one.',
  'advanced.publicKey': 'Public key',
  'advanced.blockedTitle': 'Blocked authors',
  'advanced.blockedBody': '{n} authors blocked on this computer. Blocking is yours alone: it erases nothing for anyone.',
  'advanced.blockedBody_one': '1 author blocked on this computer. Blocking is yours alone: it erases nothing for anyone.',
  'advanced.unblock': 'Unblock',

  'network.title': 'Network',
  'network.sub':
    'Connecting with other nodes is how texts travel: yours reach other people and theirs arrive here. It comes off, and turns on only if you say so.',
  'network.off': 'Off',
  'network.on': 'On',
  'network.offBody': 'Nothing comes in, nothing goes out. Your texts stay on this computer.',
  'network.onBody': 'This computer exchanges texts with the nodes below.',
  'network.warningTitle': 'Before turning it on, understand this',
  'network.warning':
    'Connecting shows your IP address to the nodes you connect with — that is how the internet works. As installed, this program connects directly; hiding the address as well takes a VPN, or the technical Tor path. Your texts stay signed only by the pseudonym: the network sees a computer, not your name.',
  'network.turnOn': 'Turn the network on',
  'network.turnOff': 'Turn off',
  'network.switchLabel': 'Network on or off',
  'network.thisNode': 'This node',
  'network.postsHere': '{n} texts kept here',
  'network.postsHere_one': '1 text kept here',
  'network.addTitle': 'Connect with a node',
  'network.addBody':
    'Paste the address of a reachable volunteer node someone shared with you. There is no public volunteer list and no automatic discovery yet. This installed program is not a public node: two programs on different computers meet through a volunteer node both can reach.',
  'network.addPlaceholder': 'https://example.org or http://…:8777',
  'network.add': 'Add node',
  'network.peersTitle': 'Connected nodes',
  'network.noPeersTitle': 'No nodes yet',
  'network.noPeersBody':
    'Paste above the address of a node belonging to someone you know. With no other computer keeping copies, your texts live only here.',
  'network.syncNow': 'Sync now',
  'network.syncing': 'Syncing…',
  'network.lastSync': 'Last exchange: {when}',
  'network.neverSynced': 'No texts exchanged yet',
  'network.received': '{n} texts received from here',
  'network.received_one': '1 text received from here',
  'network.peerError': 'Last problem: {error}',
  'network.peerProblem.unreachable': 'that node did not answer (it may be off)',
  'network.peerProblem.timeout': 'that node took too long to answer',
  'network.peerProblem.unknown_host': 'that address was not found',
  'network.peerProblem.bad_response': 'that address answered something that is not a CypherStack node',
  'network.peerProblem.http': 'that node refused the exchange (answer {code})',
  'network.peerProblem.generic': 'the exchange with that node did not work now',
  'network.removePeer': 'Disconnect',
  'network.busy': 'One moment…',
  'network.error.invalid_url': 'That address does not look valid. Check it was copied whole, starting with http:// or https://.',
  'network.error.self_peer': 'That is this very computer’s address. Paste another node’s address.',
  'network.error.network_off': 'The network is off. Turn it on first.',
  'network.error.unknown_peer': 'That node is not on the list. Refresh the page and try again.',
  'network.error.bad_action': 'The program asked for something the node did not understand. Refresh and try again.',
  'network.error.generic': 'That did not work now. This computer’s node did not answer as expected — try again in a moment.',
  'network.enabled': 'Network on. Add a node to start exchanging texts.',
  'network.disabled': 'Network off. Nothing comes in, nothing goes out.',
  'network.added': 'Node added.',
  'network.removed': 'Node disconnected.',
  'network.synced': 'Sync requested. New texts appear under Read.',

  'state.active': 'active',
  'state.committed': 'active, with a committed successor',
  'state.rotated': 'retired and replaced',
  'state.revoked': 'retired',
  'network.addOff': 'Turn the network on to add a node.',
  'footer':
    'CypherStack is an open protocol, not a company: no central server, no accounts, no global takedown. Moderation is yours — follow and block here, on your computer. Direct author support, key-locked texts, identity retirement and withdrawal by the author already work; copies already downloaded are never erased from afar.',
  'footer.contribute': 'Code and contributing',

  'notice.needIdentity': 'Create an identity first — one click, under Identity.',
  'notice.idCreated': 'Identity created on this computer. Keep the recovery key.',
  'notice.idSession':
    'Identity created for this session only: the computer refused to store the key (storage full or blocked), so it will not survive closing the program. Keep the key now.',
  'notice.forgetFailed':
    'The key could not be erased from this computer (storage blocked) — it is still here. Erase the program’s local data to remove it.',
  'notice.forgotten': 'Identity forgotten here. The key still exists wherever you kept it.',
  'notice.imported': 'You are {pseudonym} again.',
  'notice.importedSession':
    'You are {pseudonym} for this session only: the computer refused to store the key, so it will not survive closing the program. Keep your copy.',
  'notice.invalidKey': 'That key does not work — check it was copied whole (64 characters).',
  'notice.needTitleBody': 'A text needs a title and content.',
  'notice.titleLimit': 'Not published: the title has {n} characters and the limit is {max}. Shorten it — the draft is untouched.',
  'notice.bodyLimit': 'Not published: the text has {n} bytes and the limit is {max}{kind}. Shorten it — the draft is untouched.',
  'notice.tagsLimit': 'Not published: at most {max} topics, each up to {chars} characters. Fix them — the draft is untouched.',
  'notice.tagsDup': 'Not published: a topic is repeated. Remove the repeat — the draft is untouched.',
  'notice.encPublished':
    'Locked text published and verified on the node. Keep the key below now: it appears once and was never sent to anyone.',
  'notice.encNoNode':
    'Not published: no node answered. The draft stays below — try again when the node is up. The key below opens only this unconfirmed attempt; publishing again creates a new envelope with a new key.',
  'notice.encRefused':
    'Not published: the node refused it ({error}). The draft stays below. The key below opens only this unconfirmed attempt; publishing again creates a new key.',
  'notice.encNotHeld':
    'Not published: the node answered but did not keep the envelope — its local policy (anti-spam quota, refusal list, or pruning). The draft stays below; try another node or wait for the quota window. The key below opens only this attempt.',
  'notice.published':
    'Published and verified on the node. With no other nodes connected, it may be only on this computer — connect under Network for it to travel.',
  'notice.pubNoNode': 'Not published: no node answered. The draft stays below — try again when the node is up.',
  'notice.pubRefused': 'Not published: the node refused it ({error}). The draft stays below.',
  'notice.pubNotHeld':
    'Not published: the node answered but did not keep the text — its local policy (anti-spam quota, refusal list, or pruning). The draft stays below; try another node or wait for the quota window.',
  'notice.publishFailed': 'Not published. The draft stays below. Detail: {error}',
  'notice.copyKeyFailed': 'Copy failed — select the key manually.',
  'notice.tipRejected': 'Address refused: {error}',
  'notice.tipsPublished': 'Addresses published — readers can now support {pseudonym} directly, no platform and no cut.',
  'notice.tipsUnconfirmed':
    'Signed here, but the node did not confirm keeping the list (down, or it already has a newer one). Not published yet; try when a node answers.',
  'notice.tipsRetracted':
    'Addresses withdrawn — the node now serves your signed empty list, and readers are told not to send to the old ones. Nodes that never sync may keep showing the old ones.',
  'notice.tipsRetractUnconfirmed':
    'Signed here, but the node did not confirm the withdrawal (down, too old, or it already has something newer) — the old addresses may keep appearing. Try when a current node answers.',
  'notice.seqInvalid': 'The notice number must be a whole number from 1, higher than any already used for this identity.',
  'notice.commitOk':
    'Commitment published (notice no. {seq}). Only the successor’s fingerprint appeared. Keep the successor’s key offline — without it, a future change points to a dead identity.',
  'notice.statementUnconfirmed':
    'Signed here, but the node did not confirm keeping exactly this notice — it may be down, or already hold a newer one. Check the number is higher than the previous ones and try when a node answers.',
  'notice.commitRejected': 'Commitment refused: {error}',
  'notice.revokedRotated':
    'Identity retired and replaced (notice no. {seq}). Readers will see the notice and may follow the successor — followers do not move on their own. Publish as the successor from now on.',
  'notice.revoked': 'Identity retired, with no successor (notice no. {seq}). This cannot be undone.',
  'notice.revokeRejected': 'Retirement refused: {error}',
  'notice.retractOkLocked':
    'Withdrawal published and verified. Whoever verifies it stops serving the locked text and passes the notice on — copies already downloaded do not vanish, a key already handed over still opens them, and an old node may keep serving.',
  'notice.retractOk':
    'Withdrawal published and verified. Whoever verifies it stops serving the text and passes the notice on — copies already downloaded or archived do not vanish, and a node may refuse withdrawals.',
  'notice.retractUnconfirmed':
    'Signed here, but the node did not confirm keeping your withdrawal — it may be down, be old, or hold a stranger’s attempt, which withdraws nothing. The text may keep being served; try another node.',
  'notice.retractRejected': 'Withdrawal refused: {error}',
  'notice.invalidInput': 'invalid input',
  'notice.signFailed': 'the text could not be signed',
}

export type Translator = (
  key: MessageKey,
  vars?: Record<string, string | number>,
) => string

export function makeTranslator(lang: Lang): Translator {
  const table: Record<string, string> = lang === 'en' ? en : pt
  return (key, vars) => {
    const singular = vars?.n === 1 ? table[`${key}_one`] : undefined
    let text = singular ?? table[key] ?? key
    for (const [name, value] of Object.entries(vars ?? {})) {
      text = text.split(`{${name}}`).join(String(value))
    }
    return text
  }
}
