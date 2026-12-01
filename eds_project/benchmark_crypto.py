import os
import sys
import gc
import time
import json
import ctypes
import platform
import statistics

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import cryptography
from cryptography.hazmat.backends.openssl.backend import backend as openssl_backend
from client_app.core.crypto_engine import CryptoEngine


def get_system_environment() -> dict:
    """Збирає інформацію про апаратну платформу, ОС та версії криптографічних бібліотек."""
    cpu_name = platform.processor()
    if sys.platform == "win32":
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            cpu_name, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            cpu_name = cpu_name.strip()
        except Exception:
            pass

    ram_gb = None
    if sys.platform == "win32":
        try:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]
            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(stat)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
            ram_gb = round(stat.ullTotalPhys / (1024 ** 3), 1)
        except Exception:
            pass

    return {
        "cpu": cpu_name,
        "logical_cores": os.cpu_count(),
        "ram_gb": ram_gb,
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "cryptography_version": cryptography.__version__,
        "openssl_version": openssl_backend.openssl_version_text(),
    }


def _stats(samples_ms: list[float]) -> dict:
    mean_v = statistics.mean(samples_ms)
    std_v = statistics.stdev(samples_ms) if len(samples_ms) > 1 else 0.0
    median_v = statistics.median(samples_ms)
    return {
        "mean_ms": round(mean_v, 4),
        "std_ms": round(std_v, 4),
        "median_ms": round(median_v, 4),
        "runs": len(samples_ms),
    }


def run_crypto_benchmark() -> dict:
    """Експериментальний бенчмаркінг алгоритмів ЕЦП із прогрівом (warm-up) та оцінкою СКВ."""
    env_info = get_system_environment()
    algorithms = ["RSA-2048", "RSA-4096", "ECDSA", "Ed25519"]
    file_sizes = {
        "10 KB": (10 * 1024, 200),
        "1 MB": (1 * 1024 * 1024, 100),
        "10 MB": (10 * 1024 * 1024, 50),
        "50 MB": (50 * 1024 * 1024, 30),
    }
    keygen_runs = {"RSA-2048": 30, "RSA-4096": 15, "ECDSA": 200, "Ed25519": 200}

    test_payloads = {label: os.urandom(sz) for label, (sz, _) in file_sizes.items()}

    results = {
        "environment": env_info,
        "key_metrics": {},
        "performance_by_size": {label: {} for label in file_sizes},
    }

    print("=" * 102)
    print(" ЕКСПЕРИМЕНТАЛЬНЕ ДОСЛІДЖЕННЯ ШВИДКОДІЇ ТА РЕСУРСОЄМНОСТІ АЛГОРИТМІВ ЕЦП")
    print("=" * 102)
    print(f" Процесор : {env_info['cpu']} ({env_info['logical_cores']} логічних ядер)")
    print(f" Пам'ять  : {env_info['ram_gb']} ГБ ОЗП | ОС: {env_info['os']}")
    print(f" Середовище: Python {env_info['python_version']} | cryptography {env_info['cryptography_version']} | {env_info['openssl_version']}")
    print("=" * 102)

    print("\n[Таблиця 1] Генерація ключів, десеріалізація PEM та обсяг криптографічних даних:")
    print("-" * 102)
    print(
        f"{'Алгоритм':<10} | {'Генерація ключа (мс)':<24} | {'Читання PEM (мс)':<18} | "
        f"{'PKCS#8 AES (Б)':<15} | {'Публ. (Б)':<10} | {'Підпис (Б)'}"
    )
    print("-" * 102)

    loaded_keys = {}
    sample_doc = test_payloads["10 KB"]

    for algo in algorithms:
        # Warm-up генерації ключів
        for _ in range(3):
            CryptoEngine.generate_key_pair(algorithm=algo, password=None)

        kg_samples = []
        priv_pem, pub_pem = b"", b""
        gc.disable()
        try:
            for _ in range(keygen_runs[algo]):
                t0 = time.perf_counter()
                priv_pem, pub_pem = CryptoEngine.generate_key_pair(algorithm=algo, password=None)
                kg_samples.append((time.perf_counter() - t0) * 1000.0)
        finally:
            gc.enable()

        priv_enc_pem, _ = CryptoEngine.generate_key_pair(algorithm=algo, password="2026_Pin_Code")

        # Окремий замір десеріалізації PEM (щоб відокремити читання ключа від чистого часу підпису)
        pem_load_samples = []
        for _ in range(30):
            t0 = time.perf_counter()
            priv_obj = CryptoEngine.load_private_key(priv_pem, password=None)
            pem_load_samples.append((time.perf_counter() - t0) * 1000.0)

        pub_obj = CryptoEngine.load_public_key(pub_pem)
        sig_sample = CryptoEngine.sign_with_loaded_key(sample_doc, priv_obj)
        loaded_keys[algo] = (priv_obj, pub_obj)

        kg_stat = _stats(kg_samples)
        load_stat = _stats(pem_load_samples)

        results["key_metrics"][algo] = {
            "keygen_mean_ms": kg_stat["mean_ms"],
            "keygen_std_ms": kg_stat["std_ms"],
            "keygen_runs": kg_stat["runs"],
            "pem_load_mean_ms": load_stat["mean_ms"],
            "priv_pem_bytes": len(priv_pem),
            "priv_enc_pem_bytes": len(priv_enc_pem),
            "pub_pem_bytes": len(pub_pem),
            "signature_bytes": len(sig_sample),
        }

        kg_str = f"{kg_stat['mean_ms']:.3f} ± {kg_stat['std_ms']:.3f}"
        ld_str = f"{load_stat['mean_ms']:.3f}"
        print(
            f"{algo:<10} | {kg_str:>22}   | {ld_str:>16}   | "
            f"{len(priv_enc_pem):>13}   | {len(pub_pem):>8}   | {len(sig_sample):>9}"
        )

    print("\n[Таблиця 2] Чистий час підписання та верифікації (ключі попередньо завантажені в ОЗП, з warm-up):")
    print("-" * 102)
    print(
        f"{'Розмір':<8} | {'Повторів':<8} | {'Алгоритм':<10} | "
        f"{'Час підпису, мс (mean ± std)':<30} | {'Час верифікації, мс (mean ± std)':<32}"
    )
    print("-" * 102)

    # Попередній прогрів (warm-up) усіх алгоритмів перед вимірюваннями підпису та верифікації
    for algo in algorithms:
        priv_obj, pub_obj = loaded_keys[algo]
        for _ in range(25):
            s_warm = CryptoEngine.sign_with_loaded_key(sample_doc, priv_obj)
            CryptoEngine.verify_with_loaded_key(sample_doc, s_warm, pub_obj)

    for size_label, (_, n_runs) in file_sizes.items():
        payload = test_payloads[size_label]
        for algo in algorithms:
            priv_obj, pub_obj = loaded_keys[algo]

            # Локальний warm-up на поточному буфері пам'яті
            for _ in range(3):
                s_w = CryptoEngine.sign_with_loaded_key(payload, priv_obj)
                CryptoEngine.verify_with_loaded_key(payload, s_w, pub_obj)

            sign_samples = []
            verify_samples = []
            sig = b""
            is_valid = False

            gc.disable()
            try:
                for _ in range(n_runs):
                    t0 = time.perf_counter()
                    sig = CryptoEngine.sign_with_loaded_key(payload, priv_obj)
                    sign_samples.append((time.perf_counter() - t0) * 1000.0)

                for _ in range(n_runs):
                    t1 = time.perf_counter()
                    is_valid = CryptoEngine.verify_with_loaded_key(payload, sig, pub_obj)
                    verify_samples.append((time.perf_counter() - t1) * 1000.0)
            finally:
                gc.enable()

            s_stat = _stats(sign_samples)
            v_stat = _stats(verify_samples)

            results["performance_by_size"][size_label][algo] = {
                "runs": n_runs,
                "sign_mean_ms": s_stat["mean_ms"],
                "sign_std_ms": s_stat["std_ms"],
                "sign_median_ms": s_stat["median_ms"],
                "verify_mean_ms": v_stat["mean_ms"],
                "verify_std_ms": v_stat["std_ms"],
                "verify_median_ms": v_stat["median_ms"],
                "valid": is_valid,
            }

            s_str = f"{s_stat['mean_ms']:.3f} ± {s_stat['std_ms']:.3f}"
            v_str = f"{v_stat['mean_ms']:.3f} ± {v_stat['std_ms']:.3f}"
            print(f"{size_label:<8} | {n_runs:>8} | {algo:<10} | {s_str:>28}   | {v_str:>30}")
        print("-" * 102)

    return results


if __name__ == "__main__":
    data = run_crypto_benchmark()
    out_json = sys.argv[1] if len(sys.argv) > 1 else os.path.join(PROJECT_ROOT, "benchmark_results.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"\nРезультати збережено у файл: {out_json}")
