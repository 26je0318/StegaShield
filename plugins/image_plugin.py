
from pathlib import Path

import numpy as np
from PIL import Image

from core.plugin_interface import BasePlugin


class ImagePlugin(BasePlugin):

    def supported_formats(self):
        return [".png", ".bmp"]

    def analyze(self, file_path: Path):

        with Image.open(file_path) as image:

            pixels = np.array(image.convert("RGB"))

            height, width, _ = pixels.shape

            # RGB channel statistics
            average_rgb = pixels.mean(axis=(0, 1))
            minimum_rgb = pixels.min(axis=(0, 1))
            maximum_rgb = pixels.max(axis=(0, 1))
            std_rgb = pixels.std(axis=(0, 1))

            # Least Significant Bit analysis
            lsb_stats = {}

            for index, channel in enumerate(["red", "green", "blue"]):
                channel_data = pixels[:, :, index]
                lsb_values = channel_data & 1

                lsb_stats[channel] = {
                    "zero_bits": int(np.sum(lsb_values == 0)),
                    "one_bits": int(np.sum(lsb_values == 1)),
                    "one_bit_percentage": round(
                        float(np.mean(lsb_values) * 100), 2
                    )
                }

            # Bit-plane analysis
            bit_plane_stats = {}

            for bit in range(8):
                plane = (pixels >> bit) & 1

                bit_plane_stats[f"bit_{bit}"] = {
                    "zero_count": int(np.sum(plane == 0)),
                    "one_count": int(np.sum(plane == 1)),
                    "one_percentage": round(
                        float(np.mean(plane) * 100), 2
                    )
                }

            return {
                "format": image.format,
                "width": width,
                "height": height,
                "mode": image.mode,
                "total_pixels": width * height,

                "average_rgb": {
                    "red": round(float(average_rgb[0]), 2),
                    "green": round(float(average_rgb[1]), 2),
                    "blue": round(float(average_rgb[2]), 2)
                },

                "minimum_rgb": minimum_rgb.tolist(),
                "maximum_rgb": maximum_rgb.tolist(),

                "std_rgb": [
                    round(float(value), 2)
                    for value in std_rgb
                ],

                "lsb_analysis": lsb_stats,
                "bit_plane_analysis": bit_plane_stats
            }
