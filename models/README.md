# models/ — offline training of the local AI (development only)

These scripts are **not part of the installed application**. They download a licensed public sample, train a
classifier, export it to ONNX and sign it. Full explanation, limits and acceptance criteria: [docs/AI.md](../docs/AI.md).

```bash
pip install -r models/requirements-train.txt          # plus: pip install -e .
python models/fetch_sample.py --out data/ember2024-sample           # features + labels only, no malware files
python models/train.py --data data/ember2024-sample --out build/model --ablation
python models/export_onnx.py --model build/model --data data/ember2024-sample --bundle build/bundle
python models/sign.py keygen --out ~/keys/my-model-key              # once; keep the .key file private
python models/sign.py sign --bundle build/bundle --key ~/keys/my-model-key.key
```

Measure false alarms on software you vouch for (read-only, nothing leaves the machine; see docs/AI.md):

```bash
python models/measure_fp.py --bundle build/bundle --trusted-keys <folder with the .pub> --root "C:\\Program Files" --out fp-report.json
```

Then in the app: Settings → IA local → "Confiar numa chave pública de modelo…" (choose the `.pub`), pick the bundle
folder, "Testar modelo e salvar".
