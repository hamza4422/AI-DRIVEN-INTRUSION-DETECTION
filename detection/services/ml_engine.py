import os
import torch
import torch.nn as nn
import numpy as np
from torch.utils.data import DataLoader, TensorDataset
from django.conf import settings
from django.utils import timezone


# ── Improved Autoencoder ───────────────────────────────────────────
class UnifiedAutoencoder(nn.Module):
   

    def __init__(self, input_dim=40):
        super(UnifiedAutoencoder, self).__init__()

        # Encoder: 40 → 20 → 10 → 5
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 20),
            nn.BatchNorm1d(20),
            nn.LeakyReLU(0.1),

            nn.Linear(20, 10),
            nn.BatchNorm1d(10),
            nn.LeakyReLU(0.1),

            nn.Linear(10, 5),
        )

        # Decoder: 5 → 10 → 20 → 40
        self.decoder = nn.Sequential(
            nn.Linear(5, 10),
            nn.LeakyReLU(0.1),

            nn.Linear(10, 20),
            nn.BatchNorm1d(20),
            nn.LeakyReLU(0.1),

            nn.Linear(20, input_dim),
            nn.Sigmoid(),
        )

    def forward(self, x):
        return self.decoder(self.encoder(x))

    def get_reconstruction_error(self, x):
        
        self.eval()
        with torch.no_grad():
            reconstructed = self.forward(x)
            error = ((reconstructed - x) ** 2).mean()
        return error.item()


# ── Feature Vector Builder ─────────────────────────────────────────
def build_combined_vector(security_features, window_features):
 
    sf = security_features
    wf = window_features

    request_vec = [
        # Entropy & Ratios (5)
        min(sf.entropy_score / 8.0, 1.0),
        sf.special_char_ratio,
        sf.encoded_char_ratio,
        sf.digit_ratio,
        sf.uppercase_ratio,
        # Counts (7)
        min(sf.parameter_count         / 20.0, 1.0),
        min(sf.sql_keyword_count       / 10.0, 1.0),
        min(sf.xss_keyword_count       / 10.0, 1.0),
        min(sf.traversal_keyword_count /  5.0, 1.0),
        min(sf.command_keyword_count   /  5.0, 1.0),
        min(sf.suspicious_token_count  / 20.0, 1.0),
        min(sf.json_depth              / 10.0, 1.0),
        # Flags (8)
        float(sf.repeated_parameter_flag),
        float(sf.sql_keyword_flag),
        float(sf.union_select_flag),
        float(sf.or_true_flag),
        float(sf.comment_sequence_flag),
        float(sf.long_token_flag),
        float(sf.suspicious_user_agent_flag),
        float(sf.missing_common_headers_flag),
        # Metadata (5)
        float(sf.content_type_mismatch_flag),
        float(sf.script_tag_flag),
        min(sf.request.query_length  / 500.0,  1.0),
        min(sf.request.body_length   / 1000.0, 1.0),
        min(sf.request.header_count  / 20.0,   1.0),
    ]

    window_vec = [
        # Traffic (6)
        min(wf.request_count   / 1000.0, 1.0),
        min(wf.unique_paths    /  100.0, 1.0),
        min(wf.unique_entities /   50.0, 1.0),
        min(wf.post_ratio, 1.0),
        min(wf.error_rate, 1.0),
        min(wf.top_entity_ratio, 1.0),
        # Timing (2)
        min(wf.avg_response_time_ms / 5000.0, 1.0),
        max(0.0, min(1.0, (wf.burstiness_score + 1) / 2)),
        # Size (3)
        min(wf.query_mean    / 500.0,  1.0),
        min(wf.body_mean     / 1000.0, 1.0),
        min(wf.special_mean  /  10.0,  1.0),
        # Security (4)
        min(wf.avg_entropy             / 8.0,  1.0),
        min(wf.avg_parameter_count     / 20.0, 1.0),
        min(wf.high_risk_request_ratio, 1.0),
        min(wf.suspicious_keyword_rate / 10.0, 1.0),
    ]

    vec = np.array(request_vec + window_vec, dtype=np.float32)
    return np.clip(vec, 0.0, 1.0)


# ── ML Engine ──────────────────────────────────────────────────────
class MLEngine:
    MIN_TRAINING_SAMPLES = 50

    def __init__(self):
        self.device = torch.device(
            'cuda' if torch.cuda.is_available() else 'cpu'
        )
        print(f"[MLEngine] Using device: {self.device}")

        self.model         = UnifiedAutoencoder(input_dim=40).to(self.device)
        self.threshold     = 0.05
        self.is_trained    = False
        self.model_version = "untrained"
        self._load_model()

    def train(self, epochs=150, learning_rate=0.001, batch_size=32):
        
        from detection.models import RequestSecurityFeatures
        from detection.services.training_filter import TrainingDataFilter

        print("[MLEngine] Starting v4 training (mini-batch + BatchNorm)...")

        all_sf = RequestSecurityFeatures.objects.select_related(
            'request', 'request__window'
        ).filter(request__window__isnull=False)

       
        data_filter = TrainingDataFilter()
        report      = data_filter.get_contamination_report(all_sf)
        clean_sf    = data_filter.filter_clean_samples(all_sf)

        if not report['is_safe_to_train']:
            print(
                f"[MLEngine] WARNING: {report['contamination_rate']}% "
                f"contamination detected."
            )

   
        vectors = []
        for sf in clean_sf:
            try:
                wf  = sf.request.window.features
                vec = build_combined_vector(sf, wf)
                vectors.append(vec)
            except Exception:
                continue

        count = len(vectors)
        print(f"[MLEngine] Clean training samples: {count}")

        if count < self.MIN_TRAINING_SAMPLES:
            print(f"[MLEngine] Need at least {self.MIN_TRAINING_SAMPLES}. Got {count}.")
            return False

        X = torch.FloatTensor(np.array(vectors)).to(self.device)

    
        actual_batch = min(batch_size, count)
        dataset      = TensorDataset(X)
        dataloader   = DataLoader(
            dataset,
            batch_size=actual_batch,
            shuffle=True,
            drop_last=False,
        )

        # Optimizer + Scheduler
        optimizer = torch.optim.Adam(
            self.model.parameters(),
            lr=learning_rate,
            weight_decay=1e-5,
        )
        scheduler = torch.optim.lr_scheduler.StepLR(
            optimizer, step_size=50, gamma=0.5
        )
        criterion = nn.MSELoss()

        # Training Loop
        self.model.train()
        best_loss = float('inf')

        for epoch in range(epochs):
            epoch_loss  = 0.0
            batch_count = 0

            for (batch_x,) in dataloader:
                optimizer.zero_grad()
                reconstructed = self.model(batch_x)
                loss          = criterion(reconstructed, batch_x)
                loss.backward()
                optimizer.step()
                epoch_loss  += loss.item()
                batch_count += 1

            scheduler.step()
            avg_loss = epoch_loss / batch_count

            if avg_loss < best_loss:
                best_loss = avg_loss

            if (epoch + 1) % 10 == 0:
                current_lr = optimizer.param_groups[0]['lr']
                print(
                    f"[MLEngine] Epoch {epoch+1:>3}/{epochs} "
                    f"| Loss: {avg_loss:.6f} "
                    f"| Best: {best_loss:.6f} "
                    f"| LR: {current_lr:.5f}"
                )


        self.model.eval()
        with torch.no_grad():
            reconstructed  = self.model(X)
            errors         = ((reconstructed - X) ** 2).mean(dim=1)
            errors_np      = errors.cpu().numpy()
            self.threshold = float(np.percentile(errors_np, 99))*5

        print(
            f"\n[MLEngine] Training complete!"
            f"\n  Clean samples  : {count}"
            f"\n  Best Loss      : {best_loss:.6f}"
            f"\n  Threshold (P99): {self.threshold:.6f}"
            f"\n  Device         : {self.device}"
        )

        self.is_trained    = True
        self.model_version = (
            f"v4_improved_{timezone.now().strftime('%Y%m%d_%H%M')}"
        )
        self._save_model()
        return True

    def predict(self, security_features, window_features):
        if not self.is_trained:
            return {
                'is_anomaly'   : False,
                'anomaly_score': 0.0,
                'status'       : 'model_not_trained'
            }

        try:
            vec    = build_combined_vector(security_features, window_features)
            tensor = torch.FloatTensor(vec).unsqueeze(0).to(self.device)
            error  = self.model.get_reconstruction_error(tensor)

            anomaly_score = min(error / self.threshold, 1.0)
            is_anomaly    = error > self.threshold

            return {
                'is_anomaly'          : is_anomaly,
                'anomaly_score'       : round(anomaly_score, 4),
                'reconstruction_error': round(error, 6),
                'threshold'           : round(self.threshold, 6),
                'status'              : 'ok',
                'model_version'       : self.model_version,
            }

        except Exception as e:
            return {
                'is_anomaly'   : False,
                'anomaly_score': 0.0,
                'status'       : f'error: {e}'
            }

    def _save_model(self):
        models_path = settings.ML_MODELS_PATH
        os.makedirs(models_path, exist_ok=True)
        torch.save({
            'model_state'  : self.model.state_dict(),
            'threshold'    : self.threshold,
            'model_version': self.model_version,
            'is_trained'   : self.is_trained,
        }, os.path.join(models_path, 'unified_autoencoder.pt'))
        print(f"[MLEngine] Model saved → {self.model_version}")

    def _load_model(self):
        path = os.path.join(
            settings.ML_MODELS_PATH, 'unified_autoencoder.pt'
        )
        if os.path.exists(path):
            try:
                checkpoint = torch.load(
                    path,
                    map_location=self.device,
                    weights_only=False,
                )
               
                self.model.load_state_dict(
                    checkpoint['model_state'], strict=False
                )
                self.threshold     = checkpoint['threshold']
                self.model_version = checkpoint['model_version']
                self.is_trained    = checkpoint['is_trained']
                print(f"[MLEngine] Loaded model: {self.model_version}")
            except Exception as e:
                print(f"[MLEngine] Could not load model: {e}")
                print(f"[MLEngine] Starting fresh with new architecture.")


# ── Singleton ──────────────────────────────────────────────────────
_ml_engine_instance = None

def get_ml_engine():
    global _ml_engine_instance
    if _ml_engine_instance is None:
        _ml_engine_instance = MLEngine()
    return _ml_engine_instance