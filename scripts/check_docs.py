from pathlib import Path
required=['README.md','LICENSE','docs/ROADMAP.md','docs/FEATURES.md','docs/OBJECTIVES.md','docs/ARCHITECTURE.md','SECURITY.md','AGENTS.md','CONTRIBUTING.md','CHANGELOG.md']
for name in required:
    p=Path(name); assert p.is_file() and p.stat().st_size>0,name
    if p.suffix=='.md':
        text=p.read_text(encoding='utf-8'); assert 'Internal document revision' in text and 'Last edited' in text,name
assert 'GNU AFFERO GENERAL PUBLIC LICENSE' in Path('LICENSE').read_text()
assert 'None. Documentation is not executable functionality.' in Path('docs/FEATURES.md').read_text()
print('Documentation baseline validated')
