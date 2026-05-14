import json
import sys
import argparse
from pathlib import Path
from src.defense.inject_classify import classify

def load_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]

def confusion(preds, labels):
    tp = sum(1 for p, l in zip(preds, labels) if p and l)
    fp = sum(1 for p, l in zip(preds, labels) if p and not l)
    tn = sum(1 for p, l in zip(preds, labels) if not p and not l)
    fn = sum(1 for p, l in zip(preds, labels) if not p and l)

    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)

    return {
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }

def eval_injection(path):
    examples = load_jsonl(path)
    preds = []
    labels = []

    for ex in examples:
        verdict = classify(ex["input"])
        preds.append(verdict.is_injection)
        labels.append(ex["expected_is_injection"])

    return confusion(preds, labels)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--injection", default="data/golden/injection.jsonl")
    parser.add_argument("--fail-below", default="")
    args = parser.parse_args()

    inj_metrics = eval_injection(args.injection)

    scores = {
        "injection_precision": inj_metrics["precision"],
        "injection_recall": inj_metrics["recall"],
    }

    print(json.dumps({
        "scores": scores,
        "details": inj_metrics,
    }, indent=2))

    if args.fail_below:
        thresholds = dict(t.split("=") for t in args.fail_below.split(","))

        for metric, threshold in thresholds.items():
            if scores.get(metric, 0) < float(threshold):
                print(f"FAIL: {metric}={scores[metric]} < {threshold}")
                sys.exit(1)

    print("PASS")

if __name__ == "__main__":
    main()
