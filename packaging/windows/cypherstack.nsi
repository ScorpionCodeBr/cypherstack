; CypherStack — instalador para Windows (NSIS, MUI2, pt-BR).
;
; Instalação por usuário, sem pedir administrador: o programa fica em
; %LOCALAPPDATA%\Programs\CypherStack e os dados da pessoa (identidade,
; textos, o que ela segue) em %LOCALAPPDATA%\CypherStack. Desinstalar
; remove o programa e os atalhos, mas PRESERVA os dados — dito na
; primeira página do desinstalador, porque identidade não é cache.
; Mesmo padrão provado no LIV e no VOX, incluindo fechar o programa em
; execução antes de gravar por cima dele (a falha real de 2026-12-17:
; instalar por cima com o programa aberto travava os arquivos do
; Python embutido e jogava a pessoa num diálogo cru de erro).
;
; Defines esperados do builder (scripts/build_windows_installer.py):
;   VERSION   versão x.y.z, lida do pyproject.toml pelo builder
;   PAYLOAD   pasta com os arquivos do aplicativo (pyz, web\, vendor\,
;             python\, lançadores)
;   OUTFILE   caminho do .exe gerado
;   ICON      caminho do cypherstack.ico
;   LICENSE   caminho do arquivo de licença
;
; Sem assinatura digital, por decisão do mantenedor: o SmartScreen pode
; avisar na primeira abertura, e o SHA-256 publicado é a conferência
; que importa (docs/RELEASE_WINDOWS.md).

Unicode True
; Instalador 64 bits: o payload já é Python amd64 com bibliotecas
; nativas amd64, e o alvo é o Windows atual (10/11 x64).
Target amd64-unicode
RequestExecutionLevel user
SetCompressor /SOLID lzma

!ifndef VERSION
  !error "VERSION nao definida: construa com scripts/build_windows_installer.py"
!endif

Name "CypherStack"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\CypherStack"
InstallDirRegKey HKCU "Software\CypherStack" "InstallLocation"
ShowInstDetails show
ShowUninstDetails show

!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING

!define MUI_WELCOMEPAGE_TITLE "Bem-vindo ao CypherStack, publicar sem pedir licença"
!define MUI_WELCOMEPAGE_TEXT "Este assistente instala o CypherStack no seu computador, passo a passo.$\r$\n$\r$\nO CypherStack é publicação sem centro: sem conta, sem empresa dona e sem um botão central de apagar. Uma chave é a sua identidade, uma assinatura é a sua autoria. A rede vem desligada: se você quiser, conecte-se a um nó voluntário alcançável para trocar textos assinados — ainda não existe uma rede viva de voluntários.$\r$\n$\r$\nNão precisa ser administrador nem instalar nenhum outro programa: tudo o que o CypherStack precisa vem dentro deste instalador. Ao final, um ícone do CypherStack fica na sua área de trabalho.$\r$\n$\r$\nClique em Avançar para continuar."
!define MUI_FINISHPAGE_TITLE "O CypherStack foi instalado"
!define MUI_FINISHPAGE_TEXT "Pronto! O ícone do CypherStack está na sua área de trabalho e no menu Iniciar.$\r$\n$\r$\nAo abrir, o CypherStack aparece na janela dele, só na sua máquina. Sua identidade e seus textos ficam guardados na sua pasta de usuário, fora do programa: desinstalar o programa um dia não apaga quem você é nem o que você escreveu.$\r$\n$\r$\nGuarde o backup da sua chave quando o programa mostrar: sem ela, ninguém — nem nós — recupera a sua identidade. É o preço, e a garantia, de não haver dono."
!define MUI_FINISHPAGE_RUN_TEXT "Abrir o CypherStack agora"
!define MUI_FINISHPAGE_RUN_FUNCTION "AbrirCypherStackAgora"
!define MUI_UNWELCOMEPAGE_TITLE "Desinstalar o CypherStack"
!define MUI_UNWELCOMEPAGE_TEXT "Este assistente remove o programa CypherStack e os atalhos dele.$\r$\n$\r$\nA sua identidade e os seus textos — guardados em %LOCALAPPDATA%\CypherStack — NÃO serão apagados. Se você instalar o CypherStack de novo um dia, você continua sendo você, com tudo o que escreveu.$\r$\n$\r$\nClique em Avançar para continuar."

!include "MUI2.nsh"
!include "FileFunc.nsh"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${LICENSE}"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_WELCOME
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "PortugueseBR"

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1046 "ProductName" "CypherStack"
VIAddVersionKey /LANG=1046 "FileDescription" "Instalador do CypherStack, publicação sem centro"
VIAddVersionKey /LANG=1046 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1046 "ProductVersion" "${VERSION}"


; ------------------------------------------------------------------
; A pasta do programa nunca pode ser a pasta de dados — nem dentro
; dela, nem acima dela. Sem isto, escolher %LOCALAPPDATA%\CypherStack
; na página de pasta fazia o desinstalador apagar identidade e textos
; com o RMDir /r do programa (revisão de cliente rigoroso,
; 2026-12-17), quebrando a promessa da primeira página dele.
; $0 = 1 quando $INSTDIR se sobrepõe aos dados.
!macro VerificarSobreposicaoDados PREFIXO
Function ${PREFIXO}VerificarSobreposicaoDados
  StrCpy $1 $INSTDIR
  ; Tira a barra final (C:\pasta\ é a mesma pasta que C:\pasta).
  StrLen $3 $1
  IntCmp $3 3 raiz raiz 0
  StrCpy $4 $1 1 -1
  StrCmp $4 "\" 0 sem_barra
    IntOp $3 $3 - 1
    StrCpy $1 $1 $3
  sem_barra:
  StrCpy $2 "$LOCALAPPDATA\CypherStack"
  StrCmp $1 $2 proibida
  ; Programa dentro dos dados?
  StrLen $3 $2
  IntOp $3 $3 + 1
  StrCpy $4 $1 $3
  StrCmp $4 "$2\" proibida
  ; Dados dentro do programa? (inclui %LOCALAPPDATA% e afins)
  StrLen $3 $1
  IntOp $3 $3 + 1
  StrCpy $4 $2 $3
  StrCmp $4 "$1\" proibida
  StrCpy $0 0
  Return
  raiz:
  proibida:
  StrCpy $0 1
FunctionEnd
!macroend
!insertmacro VerificarSobreposicaoDados ""
!insertmacro VerificarSobreposicaoDados "un."

; A página de pasta nem deixa avançar com uma pasta sobreposta.
Function .onVerifyInstDir
  Call VerificarSobreposicaoDados
  StrCmp $0 1 0 fim
    Abort
  fim:
FunctionEnd

; ------------------------------------------------------------------
; Fechar o CypherStack em execução antes de gravar por cima dele.
; Só processos cujo executável fica dentro de $INSTDIR — nunca um
; Python qualquer da pessoa — sem reserva genérica por nome/módulo.
; Se algo ainda travar um arquivo, explicação em português simples
; com a chance de fechar e tentar de novo, nunca o diálogo cru.
; Encerrar o programa é seguro: os dados ficam fora de $INSTDIR.
Function FecharCypherStackEmExecucao
  IfFileExists "$INSTDIR\python\pythonw.exe" 0 fim
  DetailPrint "Fechando o CypherStack, se ele estiver aberto..."
  ; O caminho vai por variável de ambiente: aspas, apóstrofo
  ; ou curingas no nome da pasta da pessoa não quebram o
  ; comando nem alargam o alvo. Só encerra processo cujo
  ; executável fica dentro de $INSTDIR — nunca outro Python
  ; da pessoa (o LIV e o VOX, por exemplo, também são Python).
  System::Call 'Kernel32::SetEnvironmentVariable(t "CYPHERSTACK_INSTDIR", t "$INSTDIR")i'
  ExecWait 'powershell.exe -NoProfile -NonInteractive -Command "Get-Process -Name pythonw,python -ErrorAction SilentlyContinue | Where-Object { $$_.Path -and $$_.Path.StartsWith($$env:CYPHERSTACK_INSTDIR + [char]92, [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force"'
  Sleep 800
  ; Ainda travado? Testa abrir para gravação um arquivo que o
  ; processo segura; se não abrir, explica em português e oferece
  ; tentar de novo, em vez do diálogo cru de arquivo travado.
  tentar:
  ClearErrors
  FileOpen $9 "$INSTDIR\python\_bz2.pyd" a
  IfErrors travado
  FileClose $9
  Goto fim
  travado:
  IfSilent cancelar
  MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "O CypherStack ainda está aberto e segurando os arquivos dele, então a instalação não consegue gravar por cima.$\r$\n$\r$\nFeche a janela do CypherStack e clique em Repetir. Sua identidade e seus textos não são tocados.$\r$\n$\r$\nSe preferir, clique em Cancelar, feche o CypherStack com calma e abra o instalador de novo." IDRETRY tentar
  cancelar:
  Abort "Instalação cancelada: feche o CypherStack e abra o instalador de novo. Nada foi alterado."
  fim:
FunctionEnd

Function un.FecharCypherStackEmExecucao
  IfFileExists "$INSTDIR\python\pythonw.exe" 0 fim
  DetailPrint "Fechando o CypherStack, se ele estiver aberto..."
  ; O caminho vai por variável de ambiente: aspas, apóstrofo
  ; ou curingas no nome da pasta da pessoa não quebram o
  ; comando nem alargam o alvo. Só encerra processo cujo
  ; executável fica dentro de $INSTDIR — nunca outro Python
  ; da pessoa (o LIV e o VOX, por exemplo, também são Python).
  System::Call 'Kernel32::SetEnvironmentVariable(t "CYPHERSTACK_INSTDIR", t "$INSTDIR")i'
  ExecWait 'powershell.exe -NoProfile -NonInteractive -Command "Get-Process -Name pythonw,python -ErrorAction SilentlyContinue | Where-Object { $$_.Path -and $$_.Path.StartsWith($$env:CYPHERSTACK_INSTDIR + [char]92, [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force"'
  Sleep 800
  tentar:
  ClearErrors
  FileOpen $9 "$INSTDIR\python\_bz2.pyd" a
  IfErrors travado
  FileClose $9
  Goto fim
  travado:
  IfSilent cancelar
  MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "O CypherStack ainda está aberto e segurando os arquivos dele, então a desinstalação não consegue remover o programa.$\r$\n$\r$\nFeche a janela do CypherStack e clique em Repetir. Sua identidade e seus textos não serão apagados.$\r$\n$\r$\nSe preferir, clique em Cancelar, feche o CypherStack com calma e desinstale de novo." IDRETRY tentar
  cancelar:
  Abort "Desinstalação cancelada: feche o CypherStack e tente de novo. Nada foi removido."
  fim:
FunctionEnd

Section "CypherStack (obrigatório)" SecMain
  SectionIn RO
  ; Também aqui, porque a instalação silenciosa (/D=) não passa
  ; pela página de pasta.
  Call VerificarSobreposicaoDados
  StrCmp $0 1 0 pasta_ok
    Abort "Instalação cancelada: a pasta escolhida é a pasta de dados do CypherStack (ou contém essa pasta), onde moram a sua identidade e os seus textos. Escolha outra pasta para o programa — a sugerida serve. Nada foi alterado."
  pasta_ok:
  Call FecharCypherStackEmExecucao
  SetOutPath "$INSTDIR"
  ; Atualização sobre instalação existente: sobrescreve os arquivos do
  ; programa; identidade e textos ficam fora daqui e não são tocados.
  File /r "${PAYLOAD}\*.*"
  File "${ICON}"

  WriteUninstaller "$INSTDIR\Desinstalar.exe"

  ; Atalho sem janela preta: pythonw (sem console) roda o lançador,
  ; que só abre a janela do programa quando ele responde e mostra
  ; qualquer erro numa caixa em português.
  CreateShortcut "$DESKTOP\CypherStack.lnk" \
    "$INSTDIR\python\pythonw.exe" '"$INSTDIR\cypherstack_launcher.pyw"' \
    "$INSTDIR\cypherstack.ico" 0
  CreateDirectory "$SMPROGRAMS\CypherStack"
  CreateShortcut "$SMPROGRAMS\CypherStack\CypherStack.lnk" \
    "$INSTDIR\python\pythonw.exe" '"$INSTDIR\cypherstack_launcher.pyw"' \
    "$INSTDIR\cypherstack.ico" 0
  CreateShortcut "$SMPROGRAMS\CypherStack\Desinstalar o CypherStack.lnk" \
    "$INSTDIR\Desinstalar.exe" "" "$INSTDIR\cypherstack.ico" 0

  WriteRegStr HKCU "Software\CypherStack" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CypherStack" \
    "DisplayName" "CypherStack"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CypherStack" \
    "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CypherStack" \
    "DisplayIcon" "$INSTDIR\cypherstack.ico"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CypherStack" \
    "Publisher" "CypherStack"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CypherStack" \
    "UninstallString" '"$INSTDIR\Desinstalar.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CypherStack" \
    "QuietUninstallString" '"$INSTDIR\Desinstalar.exe" /S'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CypherStack" \
    "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CypherStack" \
    "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CypherStack" \
    "EstimatedSize" "$0"
SectionEnd

Section "Uninstall"
  Call un.FecharCypherStackEmExecucao
  Delete "$DESKTOP\CypherStack.lnk"
  RMDir /r "$SMPROGRAMS\CypherStack"
  ; Remove só o programa. Identidade e textos em
  ; %LOCALAPPDATA%\CypherStack são da pessoa e ficam — dito na
  ; primeira página deste assistente. O instalador atual recusa
  ; sobrepor as pastas, mas uma instalação antiga (ou uma pasta
  ; movida à mão) pode estar sobreposta: nesse caso, nunca um
  ; RMDir /r na pasta inteira — só os arquivos conhecidos do
  ; programa saem, um a um.
  Call un.VerificarSobreposicaoDados
  StrCmp $0 1 sobreposta normal
  sobreposta:
    DetailPrint "A pasta do programa se sobrepõe aos seus dados: removendo só os arquivos do programa, um a um."
    RMDir /r "$INSTDIR\python"
    RMDir /r "$INSTDIR\vendor"
    RMDir /r "$INSTDIR\web"
    Delete "$INSTDIR\cypherstack.pyz"
    Delete "$INSTDIR\cypherstack_launcher.pyw"
    Delete "$INSTDIR\CypherStack.cmd"
    Delete "$INSTDIR\manifest.json"
    Delete "$INSTDIR\LICENSE"
    Delete "$INSTDIR\README-FIRST.txt"
    Delete "$INSTDIR\cypherstack.ico"
    Delete "$INSTDIR\Desinstalar.exe"
    Goto removido
  normal:
    RMDir /r "$INSTDIR"
  removido:
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CypherStack"
  DeleteRegKey HKCU "Software\CypherStack"
SectionEnd

Function AbrirCypherStackAgora
  Exec '"$INSTDIR\python\pythonw.exe" "$INSTDIR\cypherstack_launcher.pyw"'
FunctionEnd
