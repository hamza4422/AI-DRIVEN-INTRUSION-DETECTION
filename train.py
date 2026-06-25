import os
import django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from detection.services.ml_engine import get_ml_engine

engine = get_ml_engine()
result = engine.train(epochs=100)

if result:
    print("\n✅ Training successful!")
    print(f"   Threshold : {engine.threshold:.6f}")
    print(f"   Version   : {engine.model_version}")
else:
    print("\n❌ Training failed — not enough clean samples.")