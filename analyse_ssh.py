
#!/usr/bin/env python3

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import argparse
import ipaddress
import re
import sys
import time


# --------------------------------------------------
# Configuration
# --------------------------------------------------
BRUTE_FORCE_THRESHOLD = 5
MAX_LINE_LENGTH = 10000
POLL_INTERVAL = 1.0  # secondes entre deux vérifications en mode temps réel

IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
REPEAT_PATTERN = re.compile(r"message repeated (\d+) times", re.IGNORECASE)

ACCEPTED_PATTERN = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>\S+)", re.IGNORECASE
)

FAILED_PATTERN = re.compile(
    r"Failed password for (?:(?:invalid user)\s+)?(?P<user>\S+) from (?P<ip>\S+)                                     ",
    re.IGNORECASE,
)

INVALID_USER_PATTERN = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+)", re.IGNORECASE
)

AUTH_FAILURE_USER_PATTERN = re.compile(r"\buser=(?P<user>\S+)")
AUTH_FAILURE_RHOST_PATTERN = re.compile(r"\brhost=(?P<ip>\S+)")


# --------------------------------------------------
# Structure de résultat
# --------------------------------------------------
@dataclass
class AnalysisResult:
    accepted_count: int = 0
    failed_count: int = 0
    invalid_user_count: int = 0
    auth_failure_count: int = 0
    malformed_lines: int = 0
    skipped_long_lines: int = 0

    ip_counter: Counter[str] = None
    failed_ip_counter: Counter[str] = None
    user_counter: Counter[str] = None
    invalid_user_counter: Counter[str] = None

    def __post_init__(self) -> None:
        if self.ip_counter is None:
            self.ip_counter = Counter()
        if self.failed_ip_counter is None:
            self.failed_ip_counter = Counter()
        if self.user_counter is None:
            self.user_counter = Counter()
        if self.invalid_user_counter is None:
            self.invalid_user_counter = Counter()


# --------------------------------------------------
# Normalisation / validation
# --------------------------------------------------
def normalize_ip(raw_ip: str | None) -> str | None:
    if not raw_ip:
        return None

    candidate = raw_ip.strip()

    # Exemple : [10.0.2.2]:20316
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]

    # Exemple : 10.0.2.2:22
    if ":" in candidate and candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.split(":", 1)[0]

    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def normalize_user(raw_user: str | None) -> str | None:
    if not raw_user:
        return None

    user = raw_user.strip().lower()
    user = user.strip("[]():;,'\"")

    if not user:
        return None

    if len(user) > 64:
        return None

    return user


def safe_repeat_count(line: str) -> int:
    match = REPEAT_PATTERN.search(line)
    if not match:
        return 1

    try:
        return max(1, int(match.group(1)))
    except ValueError:
        return 1


# --------------------------------------------------
# Analyse d'une ligne
# --------------------------------------------------
def analyse_line(line: str, result: AnalysisResult) -> list[str]:
    """
    Analyse une ligne et retourne une liste d'alertes immédiates éventuelles
    pour le mode temps réel.
    """
    alerts: list[str] = []

    line = line.strip()
    if not line:
        return alerts

    if len(line) > MAX_LINE_LENGTH:
        result.skipped_long_lines += 1
        return alerts

    repeat_count = safe_repeat_count(line)
    matched_anything = False

    # Accepted password
    accepted_match = ACCEPTED_PATTERN.search(line)
    if accepted_match:
        matched_anything = True
        result.accepted_count += 1

        ip = normalize_ip(accepted_match.group("ip"))
        user = normalize_user(accepted_match.group("user"))

        if ip:
            result.ip_counter[ip] += 1
        if user:
            result.user_counter[user] += 1

    # Invalid user
    invalid_match = INVALID_USER_PATTERN.search(line)
    if invalid_match:
        matched_anything = True
        result.invalid_user_count += 1

        ip = normalize_ip(invalid_match.group("ip"))
        user = normalize_user(invalid_match.group("user"))

        if ip:
            result.ip_counter[ip] += 1
        if user:
            result.invalid_user_counter[user] += 1

        if user and ip:
            alerts.append(f"ALERTE TEMPS RÉEL : utilisateur invalide '{user}' de                                     puis {ip}")

    # Failed password
    failed_match = FAILED_PATTERN.search(line)
    if failed_match:
        matched_anything = True
        result.failed_count += repeat_count

        ip = normalize_ip(failed_match.group("ip"))
        user = normalize_user(failed_match.group("user"))

        if ip:
            result.ip_counter[ip] += 1
            result.failed_ip_counter[ip] += repeat_count

            if result.failed_ip_counter[ip] >= BRUTE_FORCE_THRESHOLD:
                alerts.append(
                    f"ALERTE TEMPS RÉEL : brute force suspectée depuis {ip} "
                    f"({result.failed_ip_counter[ip]} échecs)"
                )

        if user:
            result.user_counter[user] += 1

    # authentication failure
    if "authentication failure" in line.lower():
        matched_anything = True
        result.auth_failure_count += 1
        result.failed_count += 1

        user_match = AUTH_FAILURE_USER_PATTERN.search(line)
        ip_match = AUTH_FAILURE_RHOST_PATTERN.search(line)

        user = normalize_user(user_match.group("user")) if user_match else None
        ip = normalize_ip(ip_match.group("ip")) if ip_match else None

        if ip:
            result.ip_counter[ip] += 1
            result.failed_ip_counter[ip] += 1

            if result.failed_ip_counter[ip] >= BRUTE_FORCE_THRESHOLD:
                alerts.append(
                    f"ALERTE TEMPS RÉEL : brute force suspectée depuis {ip} "
                    f"({result.failed_ip_counter[ip]} échecs)"
                )

        if user:
            result.user_counter[user] += 1

    # Lignes potentiellement malformées
    if not matched_anything and (
        "sshd" in line.lower()
        or "invalid user" in line.lower()
        or "accepted password" in line.lower()
        or "failed password" in line.lower()
        or "authentication failure" in line.lower()
    ):
        result.malformed_lines += 1

    return alerts


# --------------------------------------------------
# Analyse statique
# --------------------------------------------------
def analyse_file(log_path: Path) -> AnalysisResult:
    result = AnalysisResult()

    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            analyse_line(line, result)

    return result


# --------------------------------------------------
# Affichage résultats statiques
# --------------------------------------------------
def print_results(result: AnalysisResult, file_name: str) -> None:
    print(f"=== Analyse du fichier : {file_name} ===")
    print(f"Connexions réussies : {result.accepted_count}")
    print(f"Tentatives échouées (total) : {result.failed_count}")
    print(f" - dont authentication failure : {result.auth_failure_count}")
    print(f"Utilisateurs invalides : {result.invalid_user_count}")
    print(f"Lignes malformées / non exploitables : {result.malformed_lines}")
    print(f"Lignes trop longues ignorées : {result.skipped_long_lines}")

    print("\n=== IP les plus actives ===")
    if result.ip_counter:
        for ip, count in result.ip_counter.most_common(10):
            print(f"{ip} -> {count} fois")
    else:
        print("Aucune IP valide trouvée.")

    print("\n=== IP avec échecs d'authentification ===")
    if result.failed_ip_counter:
        for ip, count in result.failed_ip_counter.most_common():
            print(f"{ip} -> {count} échecs")
    else:
        print("Aucune IP en échec trouvée.")

    print(f"\n=== Alertes brute force (seuil >= {BRUTE_FORCE_THRESHOLD}) ===")
    alerts = [(ip, count) for ip, count in result.failed_ip_counter.items() if c                                     ount >= BRUTE_FORCE_THRESHOLD]

    if alerts:
        for ip, count in sorted(alerts, key=lambda x: x[1], reverse=True):
            print(f"ALERTE : {ip} suspecte avec {count} échecs")
    else:
        print("Aucune IP suspecte selon le seuil défini.")

    print("\n=== Utilisateurs invalides les plus fréquents ===")
    if result.invalid_user_counter:
        for user, count in result.invalid_user_counter.most_common(10):
            print(f"{user} -> {count} fois")
    else:
        print("Aucun utilisateur invalide détecté.")


# --------------------------------------------------
# Mode temps réel
# --------------------------------------------------
def follow_file(log_path: Path) -> int:
    """
    Surveille le fichier en continu et affiche les alertes au fil de l'eau.
    Approche SOC / Blue Team basique.
    """
    result = AnalysisResult()

    print(f"=== Mode temps réel activé sur : {log_path} ===")
    print("Surveillance des nouvelles lignes en cours... (Ctrl+C pour arrêter)\n                                     ")

    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            # Aller à la fin du fichier pour ne traiter que les nouvelles lignes
            handle.seek(0, 2)

            while True:
                position = handle.tell()
                line = handle.readline()

                if not line:
                    time.sleep(POLL_INTERVAL)
                    handle.seek(position)
                    continue

                alerts = analyse_line(line, result)

                for alert in alerts:
                    print(alert)

    except KeyboardInterrupt:
        print("\nArrêt de la surveillance temps réel.")
        print("\n=== Résumé de la session temps réel ===")
        print_results(result, log_path.name)
        return 0


# --------------------------------------------------
# Arguments
# --------------------------------------------------
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyse robuste de logs SSH (statique ou temps réel) pour S                                     OC / Blue Team."
    )
    parser.add_argument("logfile", help="Chemin du fichier log à analyser")
    parser.add_argument(
        "--follow",
        action="store_true",
        help="Surveiller le fichier en temps réel (mode type tail -f)"
    )
    return parser.parse_args()


# --------------------------------------------------
# Main
# --------------------------------------------------
def main() -> int:
    args = parse_args()
    log_path = Path(args.logfile)

    try:
        if not log_path.exists():
            print(f"Erreur : le fichier '{log_path}' n'existe pas.")
            return 1

        if not log_path.is_file():
            print(f"Erreur : '{log_path}' n'est pas un fichier valide.")
            return 1

        if args.follow:
            return follow_file(log_path)

        result = analyse_file(log_path)
        print_results(result, log_path.name)
        return 0

    except PermissionError:
        print(f"Erreur : permission refusée pour lire '{log_path}'.")
        return 1

    except OSError as exc:
        print(f"Erreur système lors de la lecture du fichier : {exc}")
        return 1

    except Exception as exc:
        print(f"Erreur inattendue : {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
