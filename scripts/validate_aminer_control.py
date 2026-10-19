from pathlib import Path
from triage.aminer_control_checks import validate

if __name__ == "__main__":
    print(validate(Path.cwd()))
