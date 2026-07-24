import subprocess
from pathlib import Path

project_dir = Path.cwd()
data_dir = project_dir / "data"
models_dir = project_dir / "models"
raw_dir = data_dir / "raw"

if not (project_dir / ".dvc").exists():
    print("Initializing DVC repository...")
    subprocess.run(["dvc", "init", "--no-scm"], cwd=project_dir, check=True)
    subprocess.run(["git", "add", ".dvc"], cwd=project_dir, check=True)

storage_dir = project_dir / "dvc-storage"
storage_dir.mkdir(parents=True, exist_ok=True)

# التأكد من إزالة أي ريموت قديم بنفس الاسم لتجنب التعارض وإضافته من جديد كافتراضي
print("Configuring local DVC remote storage...")
subprocess.run(["dvc", "remote", "remove", "myremote"], cwd=project_dir, stderr=subprocess.DEVNULL)
subprocess.run(["dvc", "remote", "add", "-d", "myremote", "dvc-storage"], cwd=project_dir, check=True)

if raw_dir.exists():
    print("Temporarily ignoring 'data/raw' in DVC...")
    raw_dvcignore = raw_dir / ".dvcignore"
    raw_dvcignore.write_text("*")

try:
    if data_dir.exists():
        print("Adding data directory to DVC...")
        subprocess.run(["dvc", "add", "data"], cwd=project_dir, check=True)

    if models_dir.exists():
        print("Adding models directory to DVC...")
        subprocess.run(["dvc", "add", "models"], cwd=project_dir, check=True)
finally:
    raw_dvcignore = raw_dir / ".dvcignore"
    if raw_dvcignore.exists():
        raw_dvcignore.unlink()

files_to_add = ["data.dvc", "models.dvc", ".dvc/config"]
gitignore_path = project_dir / ".gitignore"
if gitignore_path.exists():
    files_to_add.append(".gitignore")

data_gitignore = data_dir / ".gitignore"
if data_gitignore.exists():
    files_to_add.append(str(data_gitignore.relative_to(project_dir)))

subprocess.run(["git", "add"] + files_to_add, cwd=project_dir, check=True)

print("\nPushing data and models to local dvc-storage...")
subprocess.run(["dvc", "push"], cwd=project_dir, check=True)

print("\nSuccessfully processed, added to DVC, and stored in dvc-storage!")
print("Now run the following commands in your terminal to finish with Git:")
print("git commit -m 'Track data and models with local DVC storage'")
print("git push")