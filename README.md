# GuihGuih Cyber

<img src="guihguih_cyber/assets/logo.png" alt="Logo oficial do GuihGuih Cyber" width="144">

Aplicativo desktop local para Windows, Linux e macOS. Inclui scanner em Python com SHA-256 e regras explicáveis, histórico SQLite, monitoramento de pastas adicionado pelo usuário, cópia de quarentena reversível e interface PySide6. Tkinter permanece como alternativa mínima.

## Executar no Windows

Requer Python 3.12+. No PowerShell:

```powershell
cd 'D:\#codex\Aplicativos\GuihGuih Cyber'
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m guihguih_cyber.desktop
```

Se a instalação do PySide6 falhar ou quiser abrir a interface mínima sem Qt:

```powershell
cd 'D:\#codex\Aplicativos\GuihGuih Cyber'
.\.venv\Scripts\python.exe -m guihguih_cyber.app
```

A interface oferece análise de uma pasta escolhida, da pasta pessoal ou de um arquivo. O scanner lê arquivos em blocos, calcula SHA-256, aplica regras locais explicáveis e grava sessões em SQLite no diretório de dados do usuário.

## Testes

```powershell
python -m pytest
```

Os testes usam fixtures sintéticas. O marcador EICAR utilizado é texto inofensivo, não malware executável.

Os testes de interface rodam a janela real em modo offscreen (`pytest-qt`). No Linux, instale antes as bibliotecas do Qt (`sudo apt install libgl1 libegl1 libxcb-cursor0 libxkbcommon-x11-0`); sem elas o `pytest` não inicia. Para falhar em vez de pular os testes de interface quando o Qt não carregar, defina `GUIHGUIH_REQUIRE_UI_TESTS=1`. Qualidade de código: `ruff check .` e `mypy`.

## Recursos e limites

**Monitoramento de pastas.** O monitor usa as notificações do próprio sistema (inotify no Linux, FSEvents no macOS e ReadDirectoryChangesW no Windows) pela biblioteca `watchdog`. Se esse mecanismo não puder iniciar (limite de observadores do inotify, sistema de arquivos sem suporte, biblioteca ausente), ele passa a fazer polling, e a tela de Monitoramento mostra qual modo está realmente ativo e o motivo da troca. Nos dois modos o monitoramento é reativo: avisa depois da alteração, não bloqueia nada e pode perder arquivos de vida muito curta. No Linux, pastas com muitos subdiretórios podem exigir aumentar `fs.inotify.max_user_watches`; discos de rede costumam não gerar eventos.

- Funcionais: scanner manual, hash SHA-256, regras heurísticas explicáveis, cancelamento, histórico SQLite, monitoramento de pastas escolhidas pelo usuário (eventos do sistema, com polling como alternativa) e quarentena por cópia com hash e restauração confirmada sem sobrescrita.
- Configurações: intervalo do polling (1, 2 ou 5 s; só vale quando os eventos do sistema não estão disponíveis) e sensibilidade do alerta de mudanças rápidas, persistidos localmente.
- Monitor experimental contra rajadas: alerta quando vários arquivos distintos em pastas monitoradas mudam em 10 s. É heurístico, depende de o monitor observar os eventos (por eventos do sistema ou polling), pode gerar falsos positivos e não bloqueia nem restaura arquivos; não equivale a proteção anti-ransomware.
- Consultas e uploads para serviços externos de reputação não fazem parte do aplicativo.
- **IA local (experimental, página GuihGuih AI).** Um classificador ONNX roda neste computador e dá uma estimativa de risco para executáveis Windows (PE). O modelo incluído em `models/sample/` é uma **amostra**: treinada com uma amostra temporal do EMBER2024 (Apache-2.0), AUC 0,995 em semanas posteriores ao treino, mas só **6,9%** do malware que os antivírus não pegaram de início (conjunto *challenge*), e falsos positivos medidos apenas na amostra, não em software legítimo seu. Os instaladores (Windows, Linux e macOS com chip Apple) trazem o modelo de amostra e o ONNX Runtime; a IA vem DESLIGADA e a página GuihGuih AI a ativa com um clique, depois de você conferir a impressão digital da chave que assinou o modelo e o aviso de "amostra, não validada" (nada é confiado automaticamente). Só é carregado se a assinatura Ed25519 conferir com uma chave em que você confia; sem isso a IA fica indisponível e não opina. Achados da IA mostram nota e limiar, nunca vêm pré-marcados na vassoura e não equivalem a um antivírus. O ONNX Runtime não existe para macOS Intel: lá a IA aparece como indisponível. Detalhes, licenças, números e critérios para "validado": [docs/AI.md](docs/AI.md).
- **ClamAV (opcional, Configurações → Motores de assinatura).** Se você instalou o ClamAV e o serviço `clamd` está em execução, o scanner passa cada arquivo ao `clamd` local por soquete Unix ou `127.0.0.1` (endereços que não sejam loopback são recusados) e mostra a assinatura detectada. Vem desligado; o ClamAV não é incluído (licença GPL-2.0) e as assinaturas são atualizadas por você com o `freshclam`: o GuihGuih Cyber continua sem acessar a rede. Se o motor estiver ativado mas indisponível, ou falhar em um arquivo (limite de 25 MiB por arquivo, tempo esgotado), o arquivo aparece como *não verificado por completo*, nunca como limpo. É verificação sob demanda: não bloqueia programas antes de executarem e não substitui o Microsoft Defender. Requisitos: Linux/macOS com `clamd` ativo (ex.: `apt install clamav-daemon`); no Windows o `clamd` precisa escutar em `127.0.0.1:3310` e ser informado em Configurações (testado apenas contra um `clamd` real no Linux).
- **Varrer o computador.** O botão da Visão geral ("Varrer o Windows", "o Mac" ou "o Linux") lê todos os arquivos do disco do sistema (no Windows, `%SystemDrive%\\`) com as regras locais, SHA-256 e os motores que você ativou. Só leitura: não segue links simbólicos nem junções, não abre arquivos que estão só na nuvem (OneDrive etc., para não baixá-los), ignora pastas do sistema virtuais e a pasta de dados do próprio app, e mostra progresso e cancelamento na página Verificação. Arquivos sem permissão aparecem como erro, não como limpos. Achados só vão para a quarentena pela vassoura, com confirmação. Pede confirmação antes de começar; um disco grande leva de dezenas de minutos a horas.
- **Vassoura (opcional, desligada por padrão).** Na página Verificação, "Vassoura" lista os achados e, depois da sua confirmação, MOVE os marcados para a quarentena criptografada: copia, confere que a cópia é recuperável, confere que o arquivo ainda tem o SHA-256 detectado e é o mesmo arquivo, e só então remove o original. Achados de assinatura (ClamAV, Defender) vêm marcados; os de regra heurística não. Tudo fica no registro de auditoria e pode ser desfeito em Quarentena → Restaurar. "Confiar no arquivo selecionado" põe o SHA-256 numa lista de confiança que a vassoura nunca toca. Se o arquivo estiver em uso ou sem permissão, a cópia é guardada e o original fica onde está, com aviso.
- **Microsoft Defender (Windows).** Integração só de leitura: consulta o estado (proteção em tempo real, versão e idade das assinaturas) e, se você ativar em Configurações, pede ao próprio Defender (`Start-MpScan`) que verifique a mesma pasta e mostra o veredito dele junto com o do GuihGuih Cyber. Não desativa o Defender, não cria exclusões e não muda as configurações dele (a proteção em nuvem é do Defender). Não é uma alegação de ser "melhor que o Defender": o app complementa o antivírus do sistema, que continua sendo a proteção em tempo real. Testado com saídas simuladas do PowerShell em todos os sistemas e, no Windows, só a consulta de estado no runner da CI.
- **Proteção nativa dos outros sistemas (somente leitura).** Configurações → "Consultar proteção nativa": no Windows lista também outros antivírus registrados na Central de Segurança; no macOS mostra Gatekeeper, versão do XProtect e SIP; no Linux mostra AppArmor/SELinux e lembra que não há antivírus de arquivos nativo (use o ClamAV). No macOS e no Linux não há interface pública para pedir verificação sob demanda ao sistema, então não há botão de verificação; a leitura de macOS foi testada só com saídas simuladas.
- **YARA-X (opcional, Configurações → Motores de assinatura).** Usa regras SUAS: você escolhe uma pasta com um pacote por subpasta, cada uma com `pack.json` (`name`, `version`, `license` em SPDX, `source`) e arquivos `.yar`/`.yara`. Pacotes sem manifesto, ou com licença fora da lista aceita (padrão: MIT, Apache-2.0, BSD-2/3-Clause, ISC, CC0-1.0, DRL-1.1, MPL-2.0; editável), são recusados e listados; a licença é a declarada pelo autor do pacote, o app não consegue prová-la. Roda offline e em memória, com limite de 25 MiB e 10 s por arquivo (estouro vira "não verificado por completo", nunca "limpo"); `include` fica desativado e links simbólicos são ignorados. Achados YARA **não** vêm pré-marcados na vassoura, porque regras de terceiros dão falso positivo. O app não traz regras nem baixa nenhuma. Requisito: o pacote `yara-x` (licença BSD, conforme o PyPI), com wheels para Linux, Windows e macOS 14 ou mais novo; em macOS mais antigo o motor aparece como indisponível.
- Eventos de rede, detecção abrangente de ransomware, backups versionados e proteção pré-execução ainda não implementados.
- Quarentena cria uma cópia e mantém o original. As cópias novas são criptografadas em repouso (AES-256-GCM, em blocos, com verificação de integridade) e a chave fica no cofre de credenciais do sistema, nunca em arquivo. Requisitos: Windows Credential Manager, macOS Keychain ou, no Linux, um Secret Service ativo (GNOME Keyring ou KWallet). Sem cofre disponível, a quarentena recusa copiar (não grava em texto aberto). Se a chave for apagada do cofre, as cópias criptografadas não podem ser recuperadas. Cópias feitas por versões anteriores continuam sem criptografia e aparecem assim na lista.
- Microsoft Defender e demais proteções nativas não são alterados.
- A CI executa os testes automatizados em Windows, Linux e macOS. Consulte a página da versão para os pacotes disponíveis.

## Builds instaláveis e releases

Baixe o pacote para seu sistema em [Releases](https://github.com/GuihInc/GuihGuih-Cyber/releases). Os arquivos `SHA256SUMS-*.txt` permitem conferir a integridade dos downloads.

O workflow `Build installers` gera prévias de instalação no pull request. Após mesclar as mudanças em `main`, crie uma tag que corresponda à versão em `pyproject.toml`. A publicação depende dos testes e da geração dos pacotes de todas as plataformas.

Atualize a versão em `pyproject.toml` e crie uma tag Git com o mesmo número (por exemplo, `v0.2.0`). Ao receber a tag, o GitHub Actions testa e compila os pacotes para as plataformas suportadas; a release é publicada apenas se os builds concluírem.

| Plataforma | Arquivos | Como instalar |
|---|---|---|
| Windows x64 | `GuihGuihCyber-Setup.exe` e `GuihGuihCyber.exe` | Abra o instalador ou execute a versão portátil. |
| Linux x86-64 | `.deb`, `.rpm` e `.AppImage` | Instale com `sudo apt install ./arquivo.deb` ou `sudo dnf install ./arquivo.rpm`. Para AppImage, torne o arquivo executável com `chmod +x arquivo.AppImage` e abra-o. Os builds usam Ubuntu 24.04. |
| macOS 14 ou mais recente | `.dmg`, `.pkg` e `.app.zip` para Apple Silicon (`arm64`) e Intel (`x86_64`) | Abra o DMG e arraste o app para Aplicativos ou abra o PKG. |

Os pacotes são distribuídos sem assinatura de editor. O SmartScreen pode alertar no Windows e o Gatekeeper pode bloquear a abertura no macOS. A assinatura Authenticode e a assinatura com Developer ID seguida de notarização dependem de credenciais do mantenedor.
