from flask import Flask, render_template, request, jsonify
import pickle
import re
import csv
from urllib.parse import urlparse, unquote
import html
from pathlib import Path

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent

VECTOR_PATH = BASE_DIR / "vectorizer.pkl"
MODEL_PATH = BASE_DIR / "phishing.pkl"
PHISHING_CSV_PATH = BASE_DIR / "dataset" / "phishing_site_urls.csv"


def _load_pickle(path: Path):
    if not path.exists():
        raise RuntimeError(
            f"Required file not found: {path}. "
            f"Place the file next to app.py (for pickles) or in the dataset/ folder (for CSV)."
        )
    with open(path, "rb") as f:
        return pickle.load(f)


vector = _load_pickle(VECTOR_PATH)
model = _load_pickle(MODEL_PATH)

# ------------------------------
# Fast list-based matching (exact-ish)
# ------------------------------



def _normalize_for_matching(raw: str) -> str:
    """Normalize a URL string so we can match against phishing_site_urls.csv.

    The list file appears to store host+path (sometimes with query) for "bad".
    We normalize user input and list entries similarly for fast membership.
    """
    if raw is None:
        return ""

    s = str(raw).strip()
    if not s:
        return ""

    # Remove surrounding quotes sometimes present in CSV
    if (s.startswith("'") and s.endswith("'")) or (s.startswith('"') and s.endswith('"')):
        s = s[1:-1].strip()

    # Decode %xx once (some list entries include encoded sequences)
    s = unquote(s)

    # If the user typed without scheme, urlparse treats it as a path.
    # Add scheme to reliably parse netloc.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
        s = "http://" + s

    p = urlparse(s)

    host = (p.hostname or "").strip().lower()
    path = (p.path or "").strip()
    query = (p.query or "").strip()

    # Remove trailing slash (keep root '/').
    if path.endswith("/") and path != "/":
        path = path[:-1]

    matched = host + path

    # Keep query only if present to reduce false mismatches.
    if query:
        matched = matched + "?" + query

    return matched


def _load_phishing_list() -> set:
    phishing_set = set()
    try:
        with open(PHISHING_CSV_PATH, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                url = row.get("URL") or row.get("url")
                label = (row.get("Label") or row.get("label") or "").strip().lower()
                if not url:
                    continue
                if label == "bad":
                    phishing_set.add(_normalize_for_matching(url))
    except FileNotFoundError:
        # If file missing, fallback to ML only.
        return set()
    except Exception:
        # If parsing fails, fallback to ML only.
        return set()

    phishing_set.discard("")
    return phishing_set


PHISHING_URLS_SET = _load_phishing_list()

# ------------------------------
# ML preprocessing (must stay consistent with training)
# ------------------------------

def normalize_url_for_ml(raw: str) -> str:
    """Convert user URL -> stemmed alphabetic tokens -> space-separated string."""
    if raw is None:
        return ""

    url = raw.strip()
    if not url:
        return ""

    tokens = re.findall(r"[A-Za-z]+", url)

    # Stem
    try:
        from nltk.stem.snowball import SnowballStemmer

        stemmer = SnowballStemmer("english")
        tokens = [stemmer.stem(t) for t in tokens]
    except Exception:
        tokens = [t.lower() for t in tokens]

    return " ".join(tokens)


def predict_url_ml(cleaned_url: str):
    """Return (label, verdict, risk_score) from ML model."""
    if not cleaned_url:
        return None, "Please enter a valid URL.", 0

    pred = model.predict(vector.transform([cleaned_url]))[0]

    if pred == "bad":
        return pred, "This is a Phishing website !!", 85
    if pred == "good":
        return pred, "This is healthy and good website !!", 15

    return pred, "Something went wrong !!", 50


def predict_url(url_raw: str):
    """Fast list match first; fallback to ML if not found."""
    normalized_match = _normalize_for_matching(url_raw)
    if normalized_match and normalized_match in PHISHING_URLS_SET:
        return "bad", "This is a Phishing website !!", 95

    cleaned_url = normalize_url_for_ml(url_raw)
    return predict_url_ml(cleaned_url)


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        url = request.form.get("url", "")
        _, verdict, risk_score = predict_url(url)
        return render_template("index.html", predict=verdict, risk_score=risk_score)

    return render_template("index.html")


@app.route("/predict", methods=["POST"])
def predict_endpoint():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")
    label, verdict, risk_score = predict_url(url)
    return jsonify({
        "label": label,
        "verdict": verdict,
        "risk_score": risk_score,
    })


if __name__ == "__main__":
    app.run(debug=True)

