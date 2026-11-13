"""Text preprocessing for email and message NLP threat classification."""

from __future__ import annotations

import re
import string
from typing import List

# Robust fallback stopwords if NLTK data is not downloaded
DEFAULT_STOPWORDS = {
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and", "any", "are",
    "aren't", "as", "at", "be", "because", "been", "before", "being", "below", "between", "both",
    "but", "by", "can't", "cannot", "could", "couldn't", "did", "didn't", "do", "does", "doesn't",
    "doing", "don't", "down", "during", "each", "few", "for", "from", "further", "had", "hadn't",
    "has", "hasn't", "have", "haven't", "having", "he", "he'd", "he'll", "he's", "her", "here",
    "here's", "hers", "herself", "him", "himself", "his", "how", "how's", "i", "i'd", "i'll",
    "i'm", "i've", "if", "in", "into", "is", "isn't", "it", "it's", "its", "itself", "let's", "me",
    "more", "most", "mustn't", "my", "myself", "no", "nor", "not", "of", "off", "on", "once",
    "only", "or", "other", "ought", "our", "ours", "ourselves", "out", "over", "own", "same",
    "shan't", "she", "she'd", "she'll", "she's", "should", "shouldn't", "so", "some", "such",
    "than", "that", "that's", "the", "their", "theirs", "them", "themselves", "then", "there",
    "there's", "these", "they", "they'd", "they'll", "they're", "they've", "this", "those",
    "through", "to", "too", "under", "until", "up", "very", "was", "wasn't", "we", "we'd",
    "we'll", "we're", "we've", "were", "weren't", "what", "what's", "when", "when's", "where",
    "where's", "which", "while", "who", "who's", "whom", "why", "why's", "with", "won't",
    "would", "wouldn't", "you", "you'd", "you'll", "you're", "you've", "your", "yours",
    "yourself", "yourselves"
}

try:
    import nltk
    from nltk.corpus import stopwords
    _NLTK_STOPWORDS = set(stopwords.words("english"))
except Exception:
    _NLTK_STOPWORDS = DEFAULT_STOPWORDS


def clean_text(text: str) -> str:
    """Normalize text by converting to lowercase, stripping HTML tags, URLs, and numbers."""
    if not text:
        return ""

    # Convert to lowercase
    text = text.lower()

    # Remove HTML tags
    text = re.sub(r"<[^>]+>", " ", text)

    # Normalize URLs to a single token indicator
    text = re.sub(r"https?://\S+|www\.\S+", " urltoken ", text)

    # Normalize email addresses
    text = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", " emailtoken ", text)

    # Normalize currency and money indicators often present in spam/scams
    text = re.sub(r"[\$£€¥]\s*\d+", " moneytoken ", text)

    # Remove special punctuation and digits
    text = re.sub(r"[0-9]+", " numtoken ", text)
    text = text.translate(str.maketrans("", "", string.punctuation))

    # Strip excess whitespace
    text = re.sub(r"\s+", " ", text).strip()

    return text


def tokenize(text: str) -> List[str]:
    """Tokenize preprocessed text into word tokens."""
    cleaned = clean_text(text)
    if not cleaned:
        return []
    return cleaned.split()


def remove_stopwords(tokens: List[str]) -> List[str]:
    """Filter out common English stop words while preserving informative threat vocabulary."""
    active_stops = _NLTK_STOPWORDS or DEFAULT_STOPWORDS
    return [t for t in tokens if t not in active_stops and len(t) > 1]


def preprocess_email(text: str) -> str:
    """End-to-end preprocessing pipeline returning a space-separated string of tokens."""
    tokens = tokenize(text)
    filtered = remove_stopwords(tokens)
    return " ".join(filtered)
