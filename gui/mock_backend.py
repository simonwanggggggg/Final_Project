
# Prompt：
# 幫我做一個.py來模擬正常、異常跟恢復正常的網路情境，
# 每次回傳 Vesper 的三項特徵跟 prediction，
# 我想先測試GUI，之後再換成組員的真實資料。

import random
from datetime import datetime


def generate_probe(target_ip, probe_id, scenario):

    if scenario == "Anomaly Simulation":

        impulse_energy = random.uniform(0.08, 0.25)
        mean_rtt = random.uniform(8.0, 25.0)
        jitter_feature = random.choices(
            [0.0, 1.0],
            weights=[20, 80]
        )[0]

        prediction = random.choices(
            [1, -1],
            weights=[10, 90]
        )[0]

    else:

        impulse_energy = random.uniform(0.01, 0.05)
        mean_rtt = random.uniform(0.8, 3.5)
        jitter_feature = random.choices(
            [0.0, 1.0],
            weights=[95, 5]
        )[0]

        prediction = random.choices(
            [1, -1],
            weights=[98, 2]
        )[0]

    return {
        "Timestamp": datetime.now().isoformat(
            timespec="milliseconds"
        ),
        "Target_IP": target_ip,
        "Probe": probe_id,
        "Impulse_Energy": round(impulse_energy, 5),
        "Mean_RTT_ms": round(mean_rtt, 3),
        "Jitter_Feature": jitter_feature,
        "Prediction": prediction,
        "Scenario": scenario,
        "Source": "Simulated"
    }
