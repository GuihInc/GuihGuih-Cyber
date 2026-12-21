# Segurança, privacidade e limites

**Objetivo:** proteger apenas sistemas, redes, sites e serviços dos quais o operador é titular ou possui permissão explícita.

## Fora de escopo
- Localização ou identificação pessoal de indivíduos somente por IP.
- Captura de tráfego privado de terceiros, espionagem de celulares, keylogging, roubo de credenciais ou acesso clandestino.
- Malwares, backdoors, exploits ofensivos, controle remoto clandestino e exfiltração.
- Exclusão automática de arquivos, bloqueios irreversíveis e desativação de proteções existentes.

## Medidas obrigatórias
- Privilégios mínimos e permissões declaradas na UI.
- Configurações sensíveis armazenadas no serviço de chaves do SO.
- Logs minimizados, sanitizados e com prazos de retenção.
- Atualizações de modelos/regras com autenticidade criptográfica.
- Firewall e quarentena com revisão, lista de permissões, undo e trilha de auditoria.
- Nenhuma análise externa de arquivos ou indicadores privados sem consentimento explícito e base contratual apropriada.
- UI clara sobre estados: 'monitoramento de pastas' não significa 'bloqueio de malware antes da execução'.
- O sistema não deve interromper, substituir ou desabilitar antivírus nativo em versões iniciais.

## Quarentena criptografada
- Cada cópia nova é cifrada com AES-256-GCM em blocos de 1 MiB. A chave do arquivo vem de HKDF-SHA256 sobre a chave mestra e um sal aleatório por arquivo; cada bloco é autenticado com sua posição e um indicador de último bloco, o que detecta alteração, reordenação e truncamento.
- A chave mestra (32 bytes) fica no cofre do sistema (Windows Credential Manager, macOS Keychain, Linux Secret Service) pela biblioteca `keyring`. O app não grava essa chave em disco e não cria uma nova durante a restauração.
- Falha em modo seguro: sem cofre, a quarentena recusa copiar; uma cópia adulterada ou sem a chave não é restaurada. Após copiar, a cópia é decifrada e comparada com o hash da origem.
- Dependência: `cryptography` fica abaixo da versão 49 porque as versões 49 e seguintes não publicam roda para macOS Intel, e compilar contra o OpenSSL do sistema quebra o pacote (`_SSL_get0_group_name`). Reavaliar quando houver roda universal2 ou se o build Intel for descontinuado.
- Limites: protege o conteúdo em repouso contra leitura direta do disco por quem não acessa o cofre do usuário; não protege contra malware rodando como o mesmo usuário com acesso ao cofre. Nomes de arquivo originais continuam no banco SQLite local, sem criptografia. Cópias anteriores à criptografia permanecem em texto aberto.

## Motores de assinatura (ClamAV)

- Desligado por padrão; o usuário instala o ClamAV e o liga em Configurações. O programa não é empacotado nem vinculado (GPL-2.0).
- O conteúdo do arquivo só trafega para o `clamd` por soquete Unix ou TCP em loopback; outros endereços são recusados no código. Não há download de assinaturas nem telemetria: atualização é do `freshclam` do usuário.
- Falha, tempo esgotado ou limite de tamanho do motor resultam em `incomplete`, jamais em `clean_by_rules`. Regras locais continuam valendo quando o motor falha.
- Escopo: verificação sob demanda após o arquivo existir. Sem bloqueio pré-execução. Nenhuma exclusão é criada no Microsoft Defender.
- Testes: protocolo contra um `clamd` falso em loopback e um `clamd` real com uma assinatura sintética inofensiva (apenas Linux). Windows e macOS não foram testados contra um `clamd` real.

## IA local

- Desligada por padrão. Só carrega pacotes de modelo com assinatura Ed25519 verificada contra chaves que o usuário colocou na pasta de confiança; o app não confia em chave nenhuma sozinho: a chave da amostra vem no pacote, mas só vale depois que o usuário confere a impressão digital e confirma na página GuihGuih AI (a ativação copia o modelo de amostra e a chave para a pasta de dados do app). Qualquer falha deixa a IA indisponível (nunca "limpo").
- Arquivos não confiáveis são interpretados num processo filho com limite de tamanho (64 MiB) e tempo (30 s), que é morto no estouro. O modelo ONNX só é aberto depois de verificada assinatura e hash.
- Sem rede e sem envio de dados. A nota de IA nunca aciona a vassoura sozinha.
- Limitações e números: docs/AI.md. O extrator embutido (Apache-2.0) tem licença e alterações documentadas em `guihguih_cyber/pe_features/`.

## YARA-X

- Desligado por padrão. Nenhuma regra vem com o app e nenhuma é baixada; o usuário escolhe a pasta.
- Cada pacote precisa de `pack.json` com licença SPDX na lista aceita (padrão permissivo, editável). Expressões com parênteses não são verificáveis e são recusadas; `A OR B` vale se alguma alternativa for aceita, `A AND B` exige todas. A licença é uma declaração do autor do pacote: o app confere que existe e é aceita, não que é verdadeira.
- Limites: 500 arquivos de regra, 2 MiB por arquivo e 20 MiB no total; arquivos escaneados até 25 MiB e 10 s cada. Falha, tempo esgotado ou limite resultam em `incomplete`, nunca em limpo. `include` desativado; links simbólicos ignorados; metadados das regras são sanitizados (sem caracteres de controle, tamanho limitado) antes de aparecer na tela.
- O teste de timeout contra uma regra patológica real passa mesmo quando a regra termina rápido; o mapeamento de timeout para `incomplete` é verificado com um scanner simulado.

## Vassoura, lista de confiança e antivírus do sistema

- A vassoura só age com a opção ligada em Configurações e com confirmação a cada uso, mostrando a lista. A remoção do original exige cópia decifrada com hash igual, hash igual ao detectado e mesma identidade do arquivo (dispositivo, inode, tamanho, mtime); symlinks são recusados. Resta uma janela mínima entre a última checagem e a remoção, e arquivos em uso no Windows ficam no lugar.
- Lista de confiança por SHA-256, editável, tabela `allowlist` (migração v4).
- Defender: scripts PowerShell fixos; o caminho vai por variável de ambiente, nunca interpolado. Testes garantem que nenhum script contém cmdlets que alterem o Defender (`Set-/Add-/Remove-MpPreference`, exclusões, desativar tempo real, `Remove-MpThreat`).
- Os outros sistemas só têm leitura de estado. Nada é enviado para fora; o Defender e a Central de Segurança são consultados localmente.

## Heurística experimental de alterações rápidas
- O monitor emite um alerta local quando detecta mudanças em muitos arquivos distintos dentro de uma janela fixa de 10 segundos.
- A observação é feita nas pastas que o usuário adicionou explicitamente, por eventos do sistema (`watchdog`) ou, se eles não puderem iniciar, por polling; a interface informa o modo ativo. Em ambos os modos ela pode atrasar, perder eventos (por exemplo, estouro da fila do inotify, discos de rede ou arquivos de vida muito curta) e gerar falsos positivos.
- O alerta não bloqueia processos, não coloca arquivos em quarentena e não restaura dados. Não representa proteção anti-ransomware completa.
- O registro contém horário, regra e contagem, sem gravar os caminhos envolvidos.

## Notas por SO
- macOS: proteção avançada de execução via Endpoint Security requer entitlement `com.apple.developer.endpoint-security.client`, system extension e requisitos Apple.
- Linux: recursos fanotify podem exigir privilégios e têm limitações; implementar somente após revisão.
- Windows: interferir em mecanismos avançados de segurança e implementar drivers requer engenharia e testes especializados; não prometer substituto Defender com scanner em espaço de usuário.

## Varredura do computador

- O botão da Visão geral só lê arquivos: pede confirmação, não segue links simbólicos nem junções, não abre arquivos só-na-nuvem (atributos de recall do Windows, para não disparar downloads do OneDrive), ignora montagens virtuais/removíveis no Linux e macOS e a pasta de dados do próprio app. Nada é movido ou enviado; a quarentena só ocorre pela vassoura, com confirmação.
