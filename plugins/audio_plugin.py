
from pathlib import Path
import wave
import numpy as np

from core.plugin_interface import BasePlugin


class AudioPlugin(BasePlugin):

    def supported_formats(self):
        return [".wav"]

    def analyze(self, file_path: Path):

        with wave.open(str(file_path), "rb") as audio:

            channels = audio.getnchannels()
            sample_rate = audio.getframerate()
            frames = audio.getnframes()
            sample_width = audio.getsampwidth()

            raw_data = audio.readframes(frames)

            duration = frames / sample_rate if sample_rate else 0

        if sample_width == 1:
            samples = np.frombuffer(raw_data, dtype=np.uint8)
            samples = samples.astype(np.float32) - 128

        elif sample_width == 2:
            samples = np.frombuffer(raw_data, dtype="<i2").astype(np.float32)

        elif sample_width == 4:
            samples = np.frombuffer(raw_data, dtype="<i4").astype(np.float32)

        else:
            raise ValueError("Currently supported WAV formats: 8, 16 and 32-bit PCM.")

        if channels > 1:
            samples = samples.reshape(-1, channels).mean(axis=1)

        if len(samples) == 0:
            raise ValueError("Audio file contains no samples.")

        # Normalize waveform
        peak = float(np.max(np.abs(samples)))
        normalized = samples / peak if peak > 0 else samples

        # Keep chart data manageable
        waveform = normalized[::max(1, len(normalized) // 1000)][:1000]

        # Frequency spectrum
        spectrum = np.abs(np.fft.rfft(samples))
        frequencies = np.fft.rfftfreq(
            len(samples), d=1 / sample_rate
        )

        step = max(1, len(spectrum) // 500)

        return {
            "format": "WAV",
            "channels": channels,
            "sample_rate_hz": sample_rate,
            "duration_seconds": round(duration, 2),
            "total_frames": frames,
            "bits_per_sample": sample_width * 8,
            "peak_amplitude": round(peak, 2),
            "rms_amplitude": round(
                float(np.sqrt(np.mean(samples ** 2))), 2
            ),
            "waveform": waveform.tolist(),
            "frequencies_hz": frequencies[::step].tolist(),
            "frequency_spectrum": spectrum[::step].tolist()
        }
