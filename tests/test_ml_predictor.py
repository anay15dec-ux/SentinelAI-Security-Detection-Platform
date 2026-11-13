"""Tests for the Machine Learning inference predictor service."""

from ml_engine.prediction.predictor import EmailPredictor


def test_predictor_loaded_and_predicts():
    predictor = EmailPredictor()
    assert predictor.is_trained is True

    # Test phishing prompt
    res = predictor.predict("URGENT: Your bank password has expired. Click here to confirm login immediately.")
    assert "prediction" in res
    assert "confidence" in res
    assert res["prediction"] in ("phishing", "spam", "legitimate")
    assert 0.0 <= res["confidence"] <= 1.0


def test_predictor_batch_inference():
    predictor = EmailPredictor()
    texts = [
        "Let's meet tomorrow for lunch.",
        "Congratulations! You won 1,000,000 cash prize in our lottery!",
    ]
    batch_res = predictor.predict_batch(texts)
    assert len(batch_res) == 2
    assert all("prediction" in r for r in batch_res)
