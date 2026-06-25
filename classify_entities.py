import os, django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from detection.services.entity_classifier import EntityClassifier

print("Classifying all entities...\n")
classifier = EntityClassifier()
results    = classifier.classify_all()

print("Done! Summary:")
for etype, count in results.items():
    bar   = "█" * count if count <= 40 else "█" * 40 + "+"
    print(f"  {etype:<10} {count:>4}  {bar}")