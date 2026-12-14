# On-device model card

## What it predicts

This binary classifier learns spam-like language. Spam is an imperfect proxy for scams. It runs entirely in Kotlin for messages you explicitly share or paste into the scanner. Rules describe observable tactics. The model's sigmoid output is mapped to a heuristic tier and is never displayed as an estimate of fraud probability.

## Data and evaluation

The public [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) by Tiago Almeida and José Hidalgo (2011, [DOI 10.24432/C5CC84](https://doi.org/10.24432/C5CC84), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) supplies English spam and ham labels. The training script downloads the original ZIP or accepts a local path, checks the pinned SHA-256 and deduplicates normalized texts. It keeps the first label on collision. The source messages are excluded from the repository. Synthetic Indian examples are separately defined in train.py. The independent 48-item evaluation set in heldout.tsv is also synthetic and was reserved before deduplication and fitting.

The stratified UCI split uses seed 41. We fit 4,079 UCI messages plus 581 synthetic additions on the training side. Labels use spam or synthetic scam as positive. The table uses the classifier alone with threshold 0.5.

| Evaluation | n | Precision | Recall | F1 | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| UCI holdout | 1,020 | 97.41% | 94.17% | 95.76% | 897 | 3 | 7 | 113 |
| Synthetic combined | 48 | 95.45% | 87.50% | 91.30% | 23 | 1 | 3 | 21 |
| Synthetic English | 16 | 100% | 62.50% | 76.92% | 8 | 0 | 3 | 5 |
| Synthetic Hindi | 16 | 88.89% | 100% | 94.12% | 7 | 1 | 0 | 8 |
| Synthetic Hinglish | 16 | 100% | 100% | 100% | 8 | 0 | 0 | 8 |

The three synthetic misses were in English. The perfect result on 16 Hinglish examples has little predictive value. These are small, author-written examples that share themes and vocabulary with training templates. Normalized duplicates were excluded, but similar spam campaign templates can cross the random UCI split. The original SMS corpus predates modern Indian scams. No precision or recall estimates are available for live notifications, the combined risk system, malware, phishing or other writing systems. Collect consented, independently labeled, time-separated Indian data before considering deployment. Include hard negatives such as banks’ anti-fraud notices.

## Reproduce

Use Python 3.12 and the pinned packages. From the repository root run

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r ml/requirements.txt
OPENBLAS_NUM_THREADS=1 python ml/train.py
./gradlew :app:testDebugUnitTest --tests '*EngineTest.pythonParity'
```

Pass an optional path to the verified UCI ZIP as the last argument of train.py for an offline rerun. The script exports evaluation.json, parity.tsv and the compressed model at app/src/main/assets/model.ssm. Model.kt reads two coefficient tables and the intercept. Input normalization uses NFKC, lowercase, limited Latin and Devanagari ranges, whitespace compression and digit folding. Word unigrams and bigrams plus 3–5 character n-grams use separate sublinear TF-IDF spaces with L2 normalization. The total vocabulary contains 43,024 features. The fit uses balanced logistic regression with C=6 and 800 maximum iterations. Feature names use UTF-8 with a 16-bit length, IDF and coefficients use 32-bit floats, and the intercept is a 64-bit double. All numbers are big-endian. The parity test compares 53 predictions with absolute tolerance 0.000001. Different Unicode versions, unusual characters and very long input may produce differences outside these fixtures.

A second run in a separate workspace directory with the same ZIP and pinned environment on 13 December 2026 produced byte-identical model.ssm, parity.tsv and evaluation.json. The exported model SHA-256 was f77dee2107fea8c67728967e06cd87aeed4dfee7bdf86c980abe5a533864f44d.
