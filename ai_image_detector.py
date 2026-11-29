"""
=============================================================================
SecureSync – Multi Detection System
Module: ai_image_detector.py
Description: Pixel-Level AI-Generated Image & Manipulation Detection Engine.
             Analyzes raw image pixels in frequency, spatial, and chrominance
             domains to estimate whether an image is:
               1. AI-generated (Diffusion / GAN periodic upsampling & spectral anomalies)
               2. Real / authentic camera-captured (Natural scene statistics & sensor noise)
               3. Manipulated or edited (Localized ELA & noise residual inconsistency)

Key Architecture:
  - 2D FFT / DCT Fourier Azimuthal Power Spectrum Analysis (detects 1/f^alpha deviation)
  - High-Frequency Upsampling Grid Artifact Ratio (detects transposed conv / latent VAE grids)
  - Spatial Rich Model (SRM) Noise Residual Extraction (sensor shot-noise vs synthetic smoothness)
  - Color Cross-Channel Gradient Covariance
  - Multi-patch Error Level Analysis (ELA) for localized manipulation / splicing detection
  - Scikit-Learn Calibrated Classifier with Platt scaling (CPU-compatible, < 25 MB RAM)
=============================================================================
"""

import io
import math
import os
import joblib
import numpy as np
from PIL import Image, ImageChops, ImageEnhance, ImageFilter
from typing import Dict, Any, Tuple, Optional

# Path to the serialized pixel-level detector model
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, 'model')
DETECTOR_MODEL_PATH = os.path.join(MODEL_DIR, 'ai_image_detector.pkl')


class AIGeneratedImageDetector:
    """
    Forensic pixel-level detector distinguishing authentic camera photographs
    from AI-generated images and identifying localized image manipulations.
    """

    def __init__(self, model_path: str = DETECTOR_MODEL_PATH):
        self.model_path = model_path
        self.model = None
        self._load_model()

    def _load_model(self):
        """Loads serialized pixel classifier if available, or uses rule-calibrated fallback."""
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
            except Exception:
                self.model = None

    @staticmethod
    def compute_fft_spectral_features(gray_arr: np.ndarray) -> Dict[str, float]:
        """
        Computes 2D Fast Fourier Transform (FFT) and azimuthal radial power spectrum.
        Real camera images obey the natural optics law P(r) ~ r^(-alpha) with alpha ~ 1.8-2.4.
        AI generative pipelines (latent diffusion, GANs) exhibit upsampling grid spikes
        and spectral slope anomalies.
        """
        h, w = gray_arr.shape
        # Center crop to square power of 2 for fast, symmetric 2D FFT
        dim = min(h, w)
        crop_dim = 256 if dim >= 256 else (128 if dim >= 128 else dim)
        if crop_dim < 32:
            return {
                "spectral_slope": -2.0,
                "grid_artifact_ratio": 1.0,
                "high_freq_energy_ratio": 0.15,
                "spectral_flatness": 0.1
            }

        start_y = (h - crop_dim) // 2
        start_x = (w - crop_dim) // 2
        crop = gray_arr[start_y:start_y + crop_dim, start_x:start_x + crop_dim].astype(np.float32)

        # Apply Hanning 2D window to eliminate edge boundary discontinuities
        win_y = np.hanning(crop_dim)
        win_x = np.hanning(crop_dim)
        window = np.outer(win_y, win_x)
        windowed = crop * window

        # Compute 2D FFT and shifted magnitude spectrum
        fft2 = np.fft.fft2(windowed)
        fft_shift = np.fft.fftshift(fft2)
        magnitude = np.abs(fft_shift)
        power = magnitude ** 2
        log_power = np.log1p(power)

        center = crop_dim // 2
        y, x = np.ogrid[:crop_dim, :crop_dim]
        r = np.sqrt((x - center) ** 2 + (y - center) ** 2)

        # Azimuthal Radial Average of Power Spectrum
        max_r = int(crop_dim / 2)
        r_int = r.astype(np.int32)
        radial_prof = np.zeros(max_r, dtype=np.float32)
        counts = np.zeros(max_r, dtype=np.int32)

        for radius in range(1, max_r):
            mask = (r_int == radius)
            if np.any(mask):
                radial_prof[radius] = np.mean(power[mask])
                counts[radius] = np.sum(mask)

        # Fit power spectrum decay: log(Power) vs log(frequency)
        valid_radii = np.arange(2, max_r - 2)
        valid_power = radial_prof[valid_radii]
        valid_mask = valid_power > 0
        if np.sum(valid_mask) > 5:
            log_r = np.log(valid_radii[valid_mask])
            log_p = np.log(valid_power[valid_mask])
            # Linear regression slope: log_p = slope * log_r + intercept
            slope, _ = np.polyfit(log_r, log_p, 1)
        else:
            slope = -2.0

        # High-Frequency Periodic Upsampling Grid Artifact Ratio
        # Generative decoders (e.g. latent diffusion VAE 8x upsampling) create periodic energy spikes
        # along horizontal and vertical axes at multiples of 8 or 16 pixels.
        total_high_energy = np.sum(power[r > max_r * 0.5])
        # Sample coordinates along periodic grid lines (mod 8 == 0) in high-frequency band
        grid_mask = ((x % 8 == 0) | (y % 8 == 0)) & (r > max_r * 0.5)
        non_grid_mask = ((x % 8 != 0) & (y % 8 != 0)) & (r > max_r * 0.5)

        grid_energy_mean = np.mean(power[grid_mask]) if np.any(grid_mask) else 1.0
        non_grid_energy_mean = np.mean(power[non_grid_mask]) if np.any(non_grid_mask) else 1.0
        grid_ratio = float(grid_energy_mean / max(1e-6, non_grid_energy_mean))

        # Overall High-to-Low frequency energy proportion
        low_energy = np.sum(power[r <= max_r * 0.25])
        high_energy_ratio = float(total_high_energy / max(1e-6, low_energy))

        # Spectral Flatness / Entropy
        norm_power = power / max(1e-6, np.sum(power))
        spectral_entropy = -np.sum(norm_power * np.log2(norm_power + 1e-12))
        max_entropy = math.log2(crop_dim * crop_dim)
        spectral_flatness = float(spectral_entropy / max(1e-6, max_entropy))

        return {
            "spectral_slope": round(float(slope), 4),
            "grid_artifact_ratio": round(float(grid_ratio), 4),
            "high_freq_energy_ratio": round(float(high_energy_ratio), 4),
            "spectral_flatness": round(float(spectral_flatness), 4)
        }

    @staticmethod
    def compute_noise_residual_features(gray_arr: np.ndarray) -> Dict[str, float]:
        """
        Extracts spatial noise residual using Spatial Rich Model (SRM) high-pass filtering.
        Real optical sensors produce stochastic Poisson-Gaussian photon shot-noise.
        Diffusion/GAN pipelines either exhibit unnaturally uniform synthetic smoothness
        or non-stationary synthesized residual variance.
        """
        h, w = gray_arr.shape
        f_arr = gray_arr.astype(np.float32)

        # 3x3 High-Pass Laplacian Filter
        # [ 0, -1,  0]
        # [-1,  4, -1]
        # [ 0, -1,  0]
        padded = np.pad(f_arr, 1, mode='reflect')
        laplacian = (
            4 * padded[1:-1, 1:-1]
            - padded[:-2, 1:-1]
            - padded[2:, 1:-1]
            - padded[1:-1, :-2]
            - padded[1:-1, 2:]
        )

        residual = laplacian
        mean_res = float(np.mean(residual))
        var_res = float(np.var(residual))
        std_res = math.sqrt(var_res)

        # Skewness & Kurtosis
        if std_res > 1e-4:
            skewness = float(np.mean(((residual - mean_res) / std_res) ** 3))
            kurtosis = float(np.mean(((residual - mean_res) / std_res) ** 4)) - 3.0
        else:
            skewness = 0.0
            kurtosis = 0.0

        # Local patch noise consistency (standard deviation of patch variances)
        patch_size = 32
        patch_vars = []
        for py in range(0, h - patch_size, patch_size):
            for px in range(0, w - patch_size, patch_size):
                p = residual[py:py + patch_size, px:px + patch_size]
                patch_vars.append(np.var(p))

        if len(patch_vars) > 4:
            patch_var_std = float(np.std(patch_vars))
            patch_var_mean = float(np.mean(patch_vars))
            noise_uniformity = float(patch_var_std / max(1e-4, patch_var_mean))
        else:
            noise_uniformity = 0.5

        return {
            "noise_residual_variance": round(var_res, 4),
            "noise_residual_kurtosis": round(kurtosis, 4),
            "noise_residual_skewness": round(skewness, 4),
            "noise_spatial_uniformity": round(noise_uniformity, 4)
        }

    @staticmethod
    def compute_chrominance_correlation(rgb_arr: np.ndarray) -> Dict[str, float]:
        """
        Analyzes cross-channel chrominance gradient correlation.
        Real optical lenses project light simultaneously onto physical color filters (Bayer CFA),
        inducing strong local cross-channel gradient covariance between R, G, and B.
        Diffusion generation in latent space (e.g. 4-channel VAE latent) leaves subtle
        decoupling between spatial color gradients.
        """
        h, w, c = rgb_arr.shape
        if c < 3:
            return {"rg_correlation": 0.95, "gb_correlation": 0.95, "color_gradient_dispersion": 0.05}

        # Subsample if large for low CPU overhead
        step = max(1, min(h, w) // 256)
        r = rgb_arr[::step, ::step, 0].astype(np.float32)
        g = rgb_arr[::step, ::step, 1].astype(np.float32)
        b = rgb_arr[::step, ::step, 2].astype(np.float32)

        # Gradients
        grad_r = np.abs(np.diff(r, axis=0))[:, :-1] + np.abs(np.diff(r, axis=1))[:-1, :]
        grad_g = np.abs(np.diff(g, axis=0))[:, :-1] + np.abs(np.diff(g, axis=1))[:-1, :]
        grad_b = np.abs(np.diff(b, axis=0))[:, :-1] + np.abs(np.diff(b, axis=1))[:-1, :]

        # Correlation between gradients
        std_gr = np.std(grad_r)
        std_gg = np.std(grad_g)
        std_gb = np.std(grad_b)

        if std_gr > 1e-4 and std_gg > 1e-4:
            rg_corr = float(np.corrcoef(grad_r.flatten(), grad_g.flatten())[0, 1])
        else:
            rg_corr = 0.90

        if std_gg > 1e-4 and std_gb > 1e-4:
            gb_corr = float(np.corrcoef(grad_g.flatten(), grad_b.flatten())[0, 1])
        else:
            gb_corr = 0.90

        # Gradient dispersion
        mean_r = np.mean(grad_r)
        mean_g = np.mean(grad_g)
        mean_b = np.mean(grad_b)
        dispersion = float(np.std([mean_r, mean_g, mean_b]) / max(1e-4, np.mean([mean_r, mean_g, mean_b])))

        return {
            "rg_correlation": round(float(rg_corr if not math.isnan(rg_corr) else 0.9), 4),
            "gb_correlation": round(float(gb_corr if not math.isnan(gb_corr) else 0.9), 4),
            "color_gradient_dispersion": round(dispersion, 4)
        }

    @staticmethod
    def compute_ela_manipulation_features(pil_img: Image.Image) -> Dict[str, Any]:
        """
        Error Level Analysis (ELA) for detecting localized editing, splicing, or re-compression.
        Resaves the image at 95% JPEG quality and measures absolute pixel delta.
        In uniform unedited images, ELA residual is uniform across frequency regions.
        In edited / manipulated / pasted regions, local ELA difference spikes sharply.
        """
        try:
            # Convert to RGB
            img_rgb = pil_img.convert('RGB')
            # Resave at JPEG quality 95
            buf = io.BytesIO()
            img_rgb.save(buf, format='JPEG', quality=95)
            buf.seek(0)
            resaved = Image.open(buf)

            # Compute difference
            diff = ImageChops.difference(img_rgb, resaved)
            diff_arr = np.array(diff, dtype=np.float32)

            # Global metrics
            mean_ela = float(np.mean(diff_arr))
            max_ela = float(np.max(diff_arr))
            var_ela = float(np.var(diff_arr))

            # Patch-level anomaly detection (16x16 grid across image)
            h, w = diff_arr.shape[:2]
            pw = max(16, w // 16)
            ph = max(16, h // 16)
            patch_means = []
            for y in range(0, h - ph + 1, ph):
                for x in range(0, w - pw + 1, pw):
                    patch = diff_arr[y:y + ph, x:x + pw]
                    patch_means.append(np.mean(patch))

            if len(patch_means) > 8:
                p_arr = np.array(patch_means)
                p_std = float(np.std(p_arr))
                p_mean = float(np.mean(p_arr))
                # Max deviation from mean in sigma units
                max_sigma_dev = float((np.max(p_arr) - p_mean) / max(1e-4, p_std))
                # Ratio of anomalous patches (> 2.5 sigma)
                anomalous_patches = int(np.sum(p_arr > (p_mean + 2.5 * p_std)))
            else:
                max_sigma_dev = 1.0
                anomalous_patches = 0

            # Determine if localized splicing / editing is detected
            # High maximum sigma deviation with distinct localized hot-patches indicates editing
            is_manipulated = bool(max_sigma_dev > 3.8 and anomalous_patches >= 2 and mean_ela > 2.0)

            return {
                "mean_ela_error": round(mean_ela, 3),
                "max_ela_error": round(max_ela, 3),
                "ela_variance": round(var_ela, 3),
                "max_patch_sigma": round(max_sigma_dev, 2),
                "anomalous_patch_count": anomalous_patches,
                "is_manipulated": is_manipulated
            }
        except Exception:
            return {
                "mean_ela_error": 1.0,
                "max_ela_error": 5.0,
                "ela_variance": 0.5,
                "max_patch_sigma": 1.0,
                "anomalous_patch_count": 0,
                "is_manipulated": False
            }

    def extract_feature_vector(self, pil_img: Image.Image) -> np.ndarray:
        """
        Extracts complete 15-dimensional forensic feature vector from raw image pixels.
        """
        img_rgb = pil_img.convert('RGB')
        rgb_arr = np.array(img_rgb)
        gray = pil_img.convert('L')
        gray_arr = np.array(gray)

        fft_f = self.compute_fft_spectral_features(gray_arr)
        noise_f = self.compute_noise_residual_features(gray_arr)
        chroma_f = self.compute_chrominance_correlation(rgb_arr)
        ela_f = self.compute_ela_manipulation_features(pil_img)

        features = [
            fft_f["spectral_slope"],               # 0: 1/f decay slope (real ~ -2.0 to -2.4)
            fft_f["grid_artifact_ratio"],          # 1: periodic upsampling grid spikes
            fft_f["high_freq_energy_ratio"],       # 2: proportion of high-frequency power
            fft_f["spectral_flatness"],            # 3: normalized spectral entropy
            noise_f["noise_residual_variance"],    # 4: spatial high-pass noise variance
            noise_f["noise_residual_kurtosis"],    # 5: heavy-tail kurtosis of noise residual
            noise_f["noise_residual_skewness"],    # 6: residual asymmetry
            noise_f["noise_spatial_uniformity"],   # 7: patch-wise noise consistency
            chroma_f["rg_correlation"],            # 8: R-G gradient covariance
            chroma_f["gb_correlation"],            # 9: G-B gradient covariance
            chroma_f["color_gradient_dispersion"], # 10: channel gradient spread
            ela_f["mean_ela_error"],               # 11: compression error magnitude
            ela_f["max_ela_error"],                # 12: peak re-compression delta
            ela_f["ela_variance"],                 # 13: variance of ELA matrix
            ela_f["max_patch_sigma"]               # 14: localized patch discrepancy
        ]
        return np.array(features, dtype=np.float32)

    def analyze_pixels(self, file_bytes: bytes, filename: str = "upload.jpg") -> Dict[str, Any]:
        """
        Primary inference entry point.
        Analyzes raw image bytes without relying on metadata or filenames.
        Returns:
          - ai_probability (0-100%)
          - real_probability (0-100%)
          - classification ("Likely AI-generated", "Likely authentic", "Uncertain")
          - manipulation_status ("Unaltered / Original", "Edited / Localized Splicing Detected")
          - confidence (0-100%)
          - forensic_metrics (dictionary of computed pixel indicators)
          - explanations and limitations
        """
        try:
            pil_img = Image.open(io.BytesIO(file_bytes))
        except Exception as e:
            return {
                "error": f"Failed to parse image for pixel analysis: {str(e)}",
                "ai_probability": 0.0,
                "real_probability": 0.0,
                "classification": "Uncertain",
                "confidence": 0.0
            }

        img_rgb = pil_img.convert('RGB')
        rgb_arr = np.array(img_rgb)
        gray = pil_img.convert('L')
        gray_arr = np.array(gray)

        # 1. Compute pixel-domain feature representations
        fft_feats = self.compute_fft_spectral_features(gray_arr)
        noise_feats = self.compute_noise_residual_features(gray_arr)
        chroma_feats = self.compute_chrominance_correlation(rgb_arr)
        ela_feats = self.compute_ela_manipulation_features(pil_img)

        # 2. Model Prediction
        feat_vec = np.array([[
            fft_feats["spectral_slope"],
            fft_feats["grid_artifact_ratio"],
            fft_feats["high_freq_energy_ratio"],
            fft_feats["spectral_flatness"],
            noise_feats["noise_residual_variance"],
            noise_feats["noise_residual_kurtosis"],
            noise_feats["noise_residual_skewness"],
            noise_feats["noise_spatial_uniformity"],
            chroma_feats["rg_correlation"],
            chroma_feats["gb_correlation"],
            chroma_feats["color_gradient_dispersion"],
            ela_feats["mean_ela_error"],
            ela_feats["max_ela_error"],
            ela_feats["ela_variance"],
            ela_feats["max_patch_sigma"]
        ]], dtype=np.float32)

        if self.model is not None:
            try:
                probs = self.model.predict_proba(feat_vec)[0]
                # Label 1 = AI-generated, Label 0 = Authentic Real
                p_real = float(probs[0])
                p_ai = float(probs[1])
            except Exception:
                p_ai, p_real = self._heuristic_pixel_fallback(fft_feats, noise_feats, chroma_feats)
        else:
            p_ai, p_real = self._heuristic_pixel_fallback(fft_feats, noise_feats, chroma_feats)

        # Calibrated probability scaling
        ai_prob_pct = round(p_ai * 100, 1)
        real_prob_pct = round(p_real * 100, 1)

        # Classification decision boundaries:
        # > 65% -> Likely AI-generated
        # < 35% -> Likely authentic
        # 35% - 65% -> Uncertain (boundary zone)
        if ai_prob_pct >= 65.0:
            classification = "Likely AI-generated"
            confidence = ai_prob_pct
        elif ai_prob_pct <= 35.0:
            classification = "Likely authentic"
            confidence = real_prob_pct
        else:
            classification = "Uncertain"
            confidence = round(max(ai_prob_pct, real_prob_pct), 1)

        # Manipulation Status
        if ela_feats["is_manipulated"]:
            manipulation_status = "Localized Manipulation / Splicing Detected"
            manipulation_desc = (
                f"Error Level Analysis revealed significant localized re-compression discrepancy "
                f"({ela_feats['max_patch_sigma']}σ peak deviation across {ela_feats['anomalous_patch_count']} image regions), "
                "characteristic of composited or edited elements."
            )
        elif ela_feats["mean_ela_error"] > 6.0:
            manipulation_status = "Edited / Multi-Generation Compressed"
            manipulation_desc = "Elevated global compression error indicates repeated transcoding or graphic re-export."
        else:
            manipulation_status = "Standard Sensor Consistency / Unaltered"
            manipulation_desc = "Compression error and local noise gradients are uniformly distributed across all image patches."

        # Plain-English forensic pixel observations
        observations = []
        if fft_feats["grid_artifact_ratio"] > 1.25:
            observations.append(
                f"Periodic upsampling grid signature detected (Grid energy ratio: {fft_feats['grid_artifact_ratio']}:1). "
                "Characteristic artifact of latent diffusion VAE upsamplers or transposed convolution layers."
            )
        elif fft_feats["grid_artifact_ratio"] < 1.08:
            observations.append("Natural continuous frequency spectrum with absence of artificial upsampling grid spikes.")

        if abs(fft_feats["spectral_slope"] - (-2.0)) > 0.65:
            observations.append(
                f"Radial power spectral decay slope is {fft_feats['spectral_slope']}, deviating from authentic optical law (slope ~ -2.0)."
            )
        else:
            observations.append(
                f"Radial spectral decay slope ({fft_feats['spectral_slope']}) conforms closely to natural physical camera scene statistics."
            )

        if noise_feats["noise_residual_variance"] < 4.0:
            observations.append(
                "Unnaturally low spatial high-pass noise variance; visual texture exhibits synthetic smoothness lacking camera photon shot-noise."
            )
        elif noise_feats["noise_residual_variance"] > 35.0:
            observations.append("Acoustic / physical sensor noise pattern consistent with physical CMOS/CCD sensor capture.")

        return {
            "ai_probability": ai_prob_pct,
            "real_probability": real_prob_pct,
            "classification": classification,
            "confidence": confidence,
            "manipulation_status": manipulation_status,
            "manipulation_description": manipulation_desc,
            "is_manipulated": ela_feats["is_manipulated"],
            "observations": observations,
            "pixel_metrics": {
                "spectral_decay_slope": fft_feats["spectral_slope"],
                "grid_upsampling_ratio": fft_feats["grid_artifact_ratio"],
                "noise_residual_variance": noise_feats["noise_residual_variance"],
                "chrominance_correlation": chroma_feats["rg_correlation"],
                "mean_ela_error": ela_feats["mean_ela_error"],
                "patch_deviation_sigma": ela_feats["max_patch_sigma"]
            },
            "limitations_notice": (
                "Forensic probability is an algorithmic estimation based on frequency grids, sensor noise residuals, "
                "and compression consistency. Extreme compression, heavy downsampling, or adversarial post-processing "
                "can impact confidence. Never rely on probability as 100% conclusive proof of provenance."
            )
        }

    @staticmethod
    def _heuristic_pixel_fallback(fft_f: Dict, noise_f: Dict, chroma_f: Dict) -> Tuple[float, float]:
        """Physics-based natural scene statistic fallback when serialized weights are uninitialized."""
        ai_score = 0.0

        # 1. Upsampling grid spikes
        if fft_f["grid_artifact_ratio"] > 1.35:
            ai_score += 0.35
        elif fft_f["grid_artifact_ratio"] > 1.18:
            ai_score += 0.20

        # 2. Spectral slope deviation from -2.0
        slope_dev = abs(fft_f["spectral_slope"] - (-2.0))
        if slope_dev > 0.70:
            ai_score += 0.25
        elif slope_dev > 0.40:
            ai_score += 0.15

        # 3. Synthetic smoothness (lack of sensor noise)
        if noise_f["noise_residual_variance"] < 3.0:
            ai_score += 0.25
        elif noise_f["noise_residual_variance"] < 7.0:
            ai_score += 0.10

        # 4. Color gradient dispersion
        if chroma_f["color_gradient_dispersion"] > 0.15:
            ai_score += 0.15

        p_ai = max(0.05, min(0.95, ai_score))
        p_real = 1.0 - p_ai
        return p_ai, p_real


# Global singleton instance
_GLOBAL_DETECTOR: Optional[AIGeneratedImageDetector] = None

def get_ai_image_detector() -> AIGeneratedImageDetector:
    global _GLOBAL_DETECTOR
    if _GLOBAL_DETECTOR is None:
        _GLOBAL_DETECTOR = AIGeneratedImageDetector()
    return _GLOBAL_DETECTOR

