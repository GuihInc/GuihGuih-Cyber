# IA local (M5): o que existe, de onde vêm os dados e o que ela não é

## Estado

Um modelo **de amostra**, `ember2024-lgbm-sample-v1`, está em `models/sample/`. Ele roda 100% neste computador e é
carregado só se você confiar na chave que o assinou. **Não é validado para uso real** (veja "Critérios para validado").
Os instaladores de Windows, Linux e macOS com chip Apple trazem o ONNX Runtime, numpy, pefile e o pacote de amostra; a IA
vem desligada e a página *GuihGuih AI* a ativa (impressão digital da chave e aviso de amostra confirmados por você). No
macOS Intel não há ONNX Runtime. A cada build de release, a verificação de inicialização do pacote roda o pipeline real
(assinatura, processo-filho, extração, inferência) sobre um PE sintético e falha o build se algo não funcionar.

## Dados e licença

| Item | Fonte | Licença (verificada no original) |
|---|---|---|
| Dataset EMBER2024 (só características e rótulos, sem arquivos) | `huggingface.co/datasets/joyce8/EMBER2024`, revisão `3d23efef7c0f0b702c5024400cfff4c3744a3832` | Apache-2.0 (cartão do dataset) |
| Extrator de características (`thrember`, EMBER feature v3) | `github.com/FutureComputing4AI/EMBER2024` | Apache-2.0 (arquivo `LICENSE`) |

O extrator foi **embutido** em `guihguih_cyber/pe_features/` com o aviso da licença e a lista de alterações: (1) o
`FeatureHasher` do scikit-learn foi trocado por uma implementação própria do mesmo MurmurHash3; (2) o grupo
*Authenticode* foi removido, porque `signify`/`oscrypto` não carregam em alguns OpenSSL e abrem mais superfície de
parsing para arquivos hostis. O vetor tem 2560 dimensões (8 a menos que o original).

Verificações: o hash bate com o do scikit-learn em valores de referência (`tests/test_pe_features.py`) e o extrator
inteiro gera **vetores idênticos** aos do original em 2.932 linhas reais do EMBER2024, distribuídas por todos os
arquivos amostrados (`models/check_parity.py`: 0 divergências). Treinar com e sem Authenticode deu praticamente o
mesmo resultado (AUC no teste: 0,9950 sem, 0,9952 com), então a remoção não custou desempenho relevante.

Os rótulos do EMBER2024 vêm das detecções do VirusTotal. O modelo, portanto, aprende em boa parte o que antivírus
existentes já marcam: **não é um detector "melhor que o Microsoft Defender"** e este projeto não faz essa alegação.

## Como o modelo foi treinado (reproduzível)

`models/fetch_sample.py` → `models/train.py` → `models/export_onnx.py` → `models/sign.py` (veja `models/README.md`).
Amostra temporal: 5.000 linhas por semana e tipo (Win32/Win64); treino = 7 semanas entre 2023-09 e 2024-07,
validação (só para escolher o limiar) = semana 2024-09-15, teste = 4 semanas do split oficial de teste
(2024-09-22 a 2024-12-08) e o conjunto oficial *challenge*. Sementes, parâmetros, versões e hashes dos dados estão em
`models/sample/train_config.json`. LightGBM → ONNX com equivalência verificada em dados reais (diferença máxima
de 1,2·10⁻⁷).

## Resultados medidos (amostra; metade das linhas é malware)

| Medida | Valor |
|---|---|
| AUC no teste (40.000 linhas, semanas posteriores ao treino) | 0,9950 (Win32 0,9946, Win64 0,9954) |
| Limiar (escolhido na validação para 0,1% de falsos positivos) | 0,9912 |
| No teste, nesse limiar: falsos positivos / detecção | ≈0,03% / 75,2% (por semana: 72,7% a 77,3%) |
| **Conjunto challenge** (malware que os antivírus não detectaram de início), nesse limiar | **6,9% detectado** |

Leitura honesta: o modelo é bom em separar o que já é facilmente reconhecível e **quase não pega o malware difícil**
(6,9% do conjunto challenge). Os falsos positivos vieram de uma amostra com ≈50% de malware e arquivos "benignos" do
VirusTotal; **não foram medidos em software legítimo do seu computador**.

**Efeito da frequência real.** Em computadores comuns quase todo arquivo é legítimo. Como conta ilustrativa (não
medida): com 1 arquivo malicioso em cada 1.000, 75% de detecção e 0,03% de falsos positivos, cerca de 7 em cada 10
alertas seriam verdadeiros; com 1 em 10.000, cerca de 2 em cada 10. Por isso o alerta da IA mostra a nota, o limiar e o
aviso de amostra, **nunca é pré-marcado na vassoura** e não age sozinho.

## Segurança e falha em modo seguro

- O app **não confia em nenhuma chave por conta própria**: a chave da amostra viaja no pacote, mas só passa a valer depois
  que você confirma a impressão digital na página *GuihGuih AI*. Um pacote (`model.onnx`, `manifest.json`, `manifest.sig`) só é usado se a
  assinatura Ed25519 do `manifest.json` confere com uma chave que você colocou em *Configurações → IA local → Confiar
  numa chave pública* (a tela mostra a impressão digital para você conferir antes). O manifesto fixa o SHA-256 do modelo
  e registra dataset, revisão, licença, limiar e métricas.
- Sem pacote, sem chave, assinatura inválida, modelo alterado, manifesto incompleto, pacotes Python ausentes ou
  runtime ausente (macOS Intel): a IA fica **indisponível** e não opina; o arquivo nunca é tratado como "limpo pela IA".
- Arquivos não confiáveis são lidos por um **processo separado**, com limite de 64 MiB e 30 s; estouro ou queda do
  processo marca o arquivo como *não verificado por completo*. O modelo ONNX só é carregado depois de verificado.
- A IA avalia apenas executáveis Windows (PE, começam com `MZ`); outros formatos ficam fora do que o modelo aprendeu.
- Nada é enviado para fora: nem arquivos, nem hashes, nem nota.
- A chave privada que assinou a amostra foi gerada nesta sessão e **apagada logo após assinar**; só a pública está em
  `models/sample/sample-signer.pub`. Para modelos próprios, gere a sua chave com `models/sign.py keygen` e guarde-a.

## Medir falsos alarmes em software seu (`models/measure_fp.py`)

Ferramenta de desenvolvimento, só leitura e sem rede: analisa os PE de pastas que **você** sabe serem legítimas
(por exemplo `C:\\Windows\\System32` e `C:\\Program Files`) com o mesmo código do app (processo separado, timeout,
nada é executado) e informa quantos o modelo sinalizaria. Todo arquivo sinalizado conta como falso alarme, então não
inclua pastas que possam ter malware. Erros de análise são contados à parte, nunca como "limpo".

```bash
python models/measure_fp.py --bundle models/sample --trusted-keys <pasta com o .pub> \
    --root "C:\\Windows\\System32" --root "C:\\Program Files" --out fp-report.json
```

O relatório traz: arquivos avaliados, sinalizados no limiar do modelo, taxa com limite superior de 95% (Wilson),
quantis das notas, taxa por limiar (0,5 a 0,999) e os arquivos de maior nota (caminho e SHA-256, só para você;
não publique o arquivo como está). O limite superior importa: com 13 arquivos e 0 alarmes ele ainda é ~23%, ou seja,
poucos arquivos não provam nada. O critério 2 abaixo exige pelo menos 10.000 PEs distintos.

## Critérios para chamar um modelo de "validado" (propostos, ainda não cumpridos)

1. Treino com os dados completos de treino de Win32/Win64 (ou amostra maior documentada), não só a amostra.
2. Taxa de falsos positivos medida em um corpus **local de software legítimo** (mín. 10.000 PEs distintos, fora do
   treino) e abaixo de um alvo acordado (sugestão: ≤ 0,1%).
3. Resultado no conjunto *challenge* publicado junto com qualquer alegação de eficácia.
4. Reprodução independente do pipeline com métricas dentro de tolerância.
5. Assinatura com chave de custódia dos mantenedores, impressão digital publicada.
6. Integração nos instaladores testada em Windows, macOS e Linux (a verificação de inicialização do build cobre isso; falta teste manual em máquinas reais).

## Limites conhecidos

- Só PE (Win32/Win64). Sem .NET, ELF, APK, PDF, scripts.
- O ONNX Runtime não publica pacote para macOS Intel: lá a IA aparece como indisponível.
- A explicação mostra nota e limiar, não as características que pesaram (falta explicação local por característica).
- Modelos envelhecem: o EMBER2024 cobre 2023-09 a 2024-12 e a nota cai com o tempo sem novo treino.
