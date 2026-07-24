import subprocess
from pathlib import Path

project_dir = Path.cwd()
storage_dir = project_dir / "dvc-storage"

print("Checking DVC remote configuration...")
subprocess.run(["dvc", "remote", "remove", "myremote"], cwd=project_dir, stderr=subprocess.DEVNULL)
subprocess.run(["dvc", "remote", "add", "-d", "myremote", str(storage_dir)], cwd=project_dir, check=True)

print("Pulling data and models from DVC storage (forcing update)...")
try:
    
    subprocess.run(["dvc", "pull", "--force"], cwd=project_dir, check=True)
    print("\nSuccessfully pulled and restored all data and models to their directories!")
except subprocess.CalledProcessError as e:
    print(f"\nError occurred while pulling from DVC: {e}")