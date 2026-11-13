# SentinelAI Machine Learning Pipeline Documentation

## 1. Overview

The machine learning subsystem in SentinelAI classifies email messages into three distinct threat categories:
- **`legitimate`**: Routine, authorized corporate and personal communications.
- **`spam`**: Unsolicited commercial advertising, sweepstakes, bulk mailings.
- **`phishing`**: Malicious communications employing urgency, authority impersonation, credential harvesting links, or deceptive requests.

---

## 2. Text Preprocessing Pipeline

The preprocessing stage (`ml_engine/preprocessing/text_preprocessor.py`) normalizes noisy text data before feature extraction:

1. **Lowercasing**: Unifies case sensitivity across words.
2. **HTML Stripping**: Strips script tags, style tags, and extracts readable text using BeautifulSoup.
3. **Token Normalization**:
   - `http(s)://...` -> `urltoken` (retains presence of links without overfitting to specific domains)
   - `user@domain.com` -> `emailtoken` (normalizes email addresses)
   - `$100`, `€500` -> `moneytoken` (normalizes financial figures common in scams)
   - Raw numbers -> `numtoken`
4. **Punctuation Removal**: Cleans ASCII punctuation while preserving token boundaries.
5. **Stopword Pruning**: Eliminates high-frequency grammatical words (e.g., *the, is, at, which*) while retaining threat-informative terms.

---

## 3. Feature Extraction (TF-IDF Vectorization)

Preprocessed tokens are transformed into numerical vector space using **Term Frequency - Inverse Document Frequency (TF-IDF)**:

$$\text{TF-IDF}(t, d, D) = \text{TF}(t, d) \times \log\left(\frac{1 + |D|}{1 + |\{d \in D : t \in d\}|}\right) + 1$$

- **N-Gram Range**: `(1, 2)` (unigrams and bigrams), capturing contextual pairings such as *verify account*, *password expired*, *urgent action*.
- **Sublinear Term Frequency**: Applied to scale logarithmic term frequency:
  $$\text{TF}_{\text{sublinear}} = 1 + \log(\text{TF}) \quad \text{for } \text{TF} > 0$$
- **Max Features**: Capped at 5,000 top features to prevent high-dimensional sparsity and memory overhead.

---

## 4. Classification Models

The architecture supports multiple scikit-learn classifiers via the unified `train_model.py` pipeline:

### 4.1 Logistic Regression (Default)
- **Loss Function**: Multinomial cross-entropy (log-loss) with $L_2$ regularization.
- **Class Balancing**: Uses `class_weight='balanced'` to offset class imbalances in real-world security corpora.
- **Output**: Calibrated class probabilities using the softmax function.

### 4.2 Random Forest (Alternative)
- **Estimators**: 100 decision trees (`n_estimators=100`, `random_state=42`).
- **Parallelism**: Utilizes multi-core processing (`n_jobs=-1`).

---

## 5. Evaluation Metrics

Model performance is evaluated on a held-out test split (20%) using five metrics:

1. **Accuracy**:
   $$\text{Accuracy} = \frac{TP + TN}{TP + TN + FP + FN}$$
2. **Precision**:
   $$\text{Precision} = \frac{TP}{TP + FP}$$
3. **Recall (Sensitivity)**:
   $$\text{Recall} = \frac{TP}{TP + FN}$$
   *Crucial in security to minimize false negatives (missed phishing attacks).*
4. **F1-Score**: Harmonic mean of Precision and Recall.
5. **Confusion Matrix**: Full breakdown of true vs predicted labels across all 3 classes.

---

## 6. Training Execution Instructions

```bash
# Activate virtual environment
source venv/bin/activate

# Train starter seed benchmark
python -m ml_engine.training.train_model \
    --dataset ml_engine/datasets/seed_benchmark.csv \
    --classifier logistic_regression

# Train on full UCI SMS Spam Collection
python -m ml_engine.training.train_model \
    --dataset ml_engine/datasets/spam_dataset.csv \
    --classifier logistic_regression \
    --output email_classifier.joblib
```
