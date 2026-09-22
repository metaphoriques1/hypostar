import numpy as np


def brier_score(confidence, labels):
    confidence = np.array(confidence)
    labels = np.array(labels)
    return np.mean((confidence - labels) ** 2)


def expected_calibration_error(confidence, labels, bins=10):
    confidence = np.array(confidence)
    labels = np.array(labels)

    edges = np.linspace(0, 1, bins + 1)
    ece = 0

    for i in range(bins):
        upper_bound = confidence <= edges[i + 1] if i == bins - 1 else confidence < edges[i + 1]
        mask = (confidence >= edges[i]) & upper_bound

        if mask.sum() == 0:
            continue

        acc = labels[mask].mean()
        conf = confidence[mask].mean()

        ece += abs(acc - conf) * mask.mean()

    return float(ece)