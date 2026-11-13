# SentinelAI Machine Learning Datasets

This directory holds datasets for training the email phishing and spam detection model.

## 1. Seed Benchmark Dataset
A seed benchmark dataset is provided in `seed_benchmark.csv` for initial testing and CI/CD verification of the training and evaluation pipeline.

## 2. Using Larger Public Datasets

For full production-grade accuracy, download larger labeled corpora:

### A. UCI SMS Spam Collection
1. Download from the UCI Machine Learning Repository:
   `https://archive.ics.uci.edu/ml/datasets/SMS+Spam+Collection`
2. Extract `SMSSpamCollection` into this directory.
3. Rename to `spam_dataset.csv`.
4. Run the training script:
   ```bash
   python -m ml_engine.training.train_model --dataset ml_engine/datasets/spam_dataset.csv
   ```

### B. Nazario Phishing Corpus
1. Download the mbox or CSV files from:
   `https://monkey.org/~jose/phishing/`
2. Extract and format columns as `text,label` where label is `phishing`.

### C. Enron Email Dataset
1. Legitimate corporate emails for training ham/legitimate classifiers:
   `https://www.cs.cmu.edu/~./enron/`

## Training Execution
```bash
# Train Logistic Regression model
python -m ml_engine.training.train_model --dataset ml_engine/datasets/seed_benchmark.csv --classifier logistic_regression

# Train Random Forest model
python -m ml_engine.training.train_model --dataset ml_engine/datasets/seed_benchmark.csv --classifier random_forest --output email_classifier_rf.joblib
```
