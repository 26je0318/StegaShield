import zlib
import streamlit as st
from PIL import Image
import numpy as np
import hashlib
import io
import wave
from pathlib import Path
import tempfile
from core.plugin_manager import PluginManager
import secrets
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import hmac
from cryptography.exceptions import InvalidTag

# ---------------- PLUGIN SYSTEM ----------------

plugin_manager = PluginManager()
plugin_manager.discover_plugins()


# ---------------- LSB STEGANOGRAPHY FUNCTIONS ----------------


def hide_message(image, message, password):

    if not password:
        raise ValueError("Password is required.")

    pixels = np.array(image.convert("RGB"), dtype=np.uint8)
    flat_pixels = pixels.reshape(-1)

    marker = b"STEGASHD"
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)

    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        300000,
        dklen=32
    )

    message_bytes = message.encode("utf-8")

    encrypted_data = AESGCM(key).encrypt(
        nonce,
        message_bytes,
        marker + salt
    )

    header = (
        marker
        + salt
        + nonce
        + len(encrypted_data).to_bytes(4, "big")
    )

    header_bits = np.unpackbits(
        np.frombuffer(header, dtype=np.uint8)
    )

    header_size = len(header_bits)

    available_count = flat_pixels.size - header_size
    payload_bits = np.unpackbits(
        np.frombuffer(encrypted_data, dtype=np.uint8)
    )

    if len(payload_bits) > available_count:
        raise ValueError("Message is too large for this image.")

    seed = int.from_bytes(
        hmac.new(
            key,
            b"StegaShield positions" + salt,
            hashlib.sha256
        ).digest()[:8],
        "big"
    )

    rng = np.random.default_rng(seed)

    positions = rng.choice(
        available_count,
        size=len(payload_bits),
        replace=False
    ) + header_size

    flat_pixels[:header_size] = (
        (flat_pixels[:header_size] & 254) | header_bits
    )

    flat_pixels[positions] = (
        (flat_pixels[positions] & 254) | payload_bits
    )

    return Image.fromarray(pixels)


def extract_message(image, password):

    if not password:
        raise ValueError("Password is required.")

    pixels = np.array(image.convert("RGB"), dtype=np.uint8)
    flat_pixels = pixels.reshape(-1)

    header_size = 40 * 8

    if flat_pixels.size < header_size:
        raise ValueError("Image is too small.")

    header_bits = flat_pixels[:header_size] & 1
    header = np.packbits(header_bits).tobytes()

    marker = header[:8]

    if marker != b"STEGASHD":
        raise ValueError("No valid StegaShield message found.")

    salt = header[8:24]
    nonce = header[24:36]
    encrypted_length = int.from_bytes(header[36:40], "big")

    payload_bit_count = encrypted_length * 8
    available_count = flat_pixels.size - header_size

    if payload_bit_count > available_count:
        raise ValueError("Invalid message length.")

    key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        300000,
        dklen=32
    )

    seed = int.from_bytes(
        hmac.new(
            key,
            b"StegaShield positions" + salt,
            hashlib.sha256
        ).digest()[:8],
        "big"
    )

    rng = np.random.default_rng(seed)

    positions = rng.choice(
        available_count,
        size=payload_bit_count,
        replace=False
    ) + header_size

    encrypted_bits = flat_pixels[positions] & 1
    encrypted_data = np.packbits(encrypted_bits).tobytes()

    try:
        message_bytes = AESGCM(key).decrypt(
            nonce,
            encrypted_data,
            marker + salt
        )
    except InvalidTag:
        raise ValueError(
            "Incorrect password or message integrity check failed."
        )

    try:
        return message_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Extracted data is not valid UTF-8 text.")




# ---------------- PAGE SETTINGS ----------------

st.set_page_config(
    page_title="StegaShield",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- DARK THEME ----------------

# ---------------- PREMIUM DARK THEME ----------------

st.markdown("""
<style>

/* Main application */
.stApp {
    background: linear-gradient(135deg, #080D1B, #10182B);
    color: #F1F5F9;
}

/* Top Streamlit toolbar */
[data-testid="stHeader"] {
    background: #080D1B;
}

/* Main content spacing */
.block-container {
    padding-top: 2.5rem;
    padding-bottom: 3rem;
    max-width: 1450px;
}

/* Main headings */
h1 {
    color: #F8FAFC !important;
    font-weight: 800 !important;
    letter-spacing: -1px;
}

h2, h3 {
    color: #A5B4FC !important;
    font-weight: 700 !important;
}

/* All normal text */
.stApp p,
.stApp label,
.stApp span,
.stApp li {
    color: #CBD5E1;
}

/* Sidebar */
section[data-testid="stSidebar"] {
    background: #0D1528;
    border-right: 1px solid #253451;
}

section[data-testid="stSidebar"] h1,
section[data-testid="stSidebar"] h2,
section[data-testid="stSidebar"] p,
section[data-testid="stSidebar"] label {
    color: #E2E8F0 !important;
}

/* Sidebar navigation */
section[data-testid="stSidebar"] [role="radiogroup"] label {
    background: #141F36;
    border: 1px solid #293957;
    border-radius: 10px;
    padding: 10px;
    margin-bottom: 7px;
    transition: 0.2s ease;
}

section[data-testid="stSidebar"] [role="radiogroup"] label:hover {
    background: #24345A;
    border-color: #818CF8;
}

/* Metric cards */
[data-testid="stMetric"] {
    background: linear-gradient(145deg, #17243D, #111B30);
    border: 1px solid #33466B;
    border-radius: 16px;
    padding: 22px;
    box-shadow: 0 5px 20px rgba(0,0,0,0.18);
}

[data-testid="stMetricLabel"] p {
    color: #A5B4FC !important;
    font-size: 14px !important;
}

[data-testid="stMetricValue"] {
    color: #FFFFFF !important;
    font-weight: 800;
}

/* Buttons */
.stButton button {
    background: linear-gradient(90deg, #6366F1, #8B5CF6);
    color: white !important;
    border: none;
    border-radius: 10px;
    padding: 9px 20px;
    font-weight: 600;
    transition: 0.2s ease;
}

.stButton button:hover {
    background: linear-gradient(90deg, #4F46E5, #7C3AED);
    box-shadow: 0 0 18px rgba(129,140,248,0.35);
}

/* File uploader */
[data-testid="stFileUploader"] {
    background: #141F36;
    border: 1px dashed #6474B5;
    border-radius: 14px;
    padding: 14px;
}

/* Input text */
.stTextInput input,
.stTextArea textarea {
    background: #141F36;
    color: white;
    border: 1px solid #33466B;
}

/* Alerts */
[data-testid="stAlert"] {
    border-radius: 12px;
}

/* Dividers */
hr {
    border-color: #293957;
}

/* Hide Streamlit footer */
footer {
    visibility: hidden;
}

</style>
""", unsafe_allow_html=True)



# ---------------- SIDEBAR ----------------

st.sidebar.title("🛡️ StegaShield")
st.sidebar.caption("DIGITAL FORENSICS LAB")
st.sidebar.divider()

st.sidebar.subheader("Navigation")

page = st.sidebar.radio(
    "Go to",
    [
        "🏠 Dashboard",
        "🔍 File Inspector",
        "🎨 Pixel Detective",
        "🔐 Steganography",
        "📊 Forensic Reports"
    ],
    label_visibility="collapsed"
)

st.sidebar.divider()
st.sidebar.caption("Version 0.2 | Development Build")
# ---------------- PAGE NAVIGATION ----------------

if page == "🏠 Dashboard":

    st.title("Welcome to StegaShield")

    st.write(
        "Your Multi-Format Steganography "
        "and Digital Forensics Platform."
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Core Modules", "5")
    col2.metric("Supported Formats", "7")
    col3.metric("Version", "0.2")

    st.info("Select File Inspector...")

    st.stop()


elif page == "🎨 Pixel Detective":

    st.title("🎨 Pixel Detective")
    st.write(
        "Explore image pixels, RGB channels "
        "and individual colour values."
    )

    st.divider()

    uploaded_image = st.file_uploader(
        "Upload an image for pixel analysis",
        type=["png", "jpg", "jpeg", "bmp"],
        key="pixel_detective_upload"
    )

    if uploaded_image is not None:

        # Read image
        image = Image.open(uploaded_image).convert("RGB")
        pixels = np.array(image)

        height, width, channels = pixels.shape

        st.success("Image loaded successfully!")

        # Image overview
        st.subheader("1. Image Overview")

        col1, col2, col3 = st.columns(3)

        col1.metric("Width", f"{width} px")
        col2.metric("Height", f"{height} px")
        col3.metric("Total Pixels", f"{width * height:,}")

        st.image(
            image,
            caption="Original Image",
            use_container_width=True
        )

        st.divider()

        # Select pixel coordinates
        st.subheader("2. Select a Pixel")

        col1, col2 = st.columns(2)

        with col1:
            x = st.slider(
                "Horizontal Position (X)",
                min_value=0,
                max_value=width - 1,
                value=width // 2
            )

        with col2:
            y = st.slider(
                "Vertical Position (Y)",
                min_value=0,
                max_value=height - 1,
                value=height // 2
            )

        # Get selected pixel RGB
        red, green, blue = [
            int(value) for value in pixels[y, x]
        ]

        hex_color = "#{:02X}{:02X}{:02X}".format(
            red, green, blue
        )

        st.subheader("3. Selected Pixel Analysis")

        col1, col2, col3 = st.columns(3)

        col1.metric("Red", red)
        col2.metric("Green", green)
        col3.metric("Blue", blue)

        st.write("Pixel Coordinates:", (x, y))
        st.write("HEX Colour:", hex_color)

        st.markdown(
            f"""
            <div style="
                height:65px;
                background:{hex_color};
                border-radius:12px;
                border:1px solid #64748b;
            "></div>
            """,
            unsafe_allow_html=True
        )

        # Magnified pixel region
        st.subheader("4. Pixel Magnifier")

        radius = 5

        left = max(0, x - radius)
        upper = max(0, y - radius)
        right = min(width, x + radius + 1)
        lower = min(height, y + radius + 1)

        crop = image.crop(
            (left, upper, right, lower)
        )

        magnified = crop.resize(
            (440, 440),
            Image.Resampling.NEAREST
        )

        st.image(
            magnified,
            caption="Magnified selected pixel region",
            width=440
        )

        # RGB channel separation
        st.divider()
        st.subheader("5. RGB Channel Analysis")

        red_channel = np.zeros_like(pixels)
        green_channel = np.zeros_like(pixels)
        blue_channel = np.zeros_like(pixels)

        red_channel[:, :, 0] = pixels[:, :, 0]
        green_channel[:, :, 1] = pixels[:, :, 1]
        blue_channel[:, :, 2] = pixels[:, :, 2]

        col1, col2, col3 = st.columns(3)

        with col1:
            st.write("🔴 Red Channel")
            st.image(
                red_channel,
                use_container_width=True
            )

        with col2:
            st.write("🟢 Green Channel")
            st.image(
                green_channel,
                use_container_width=True
            )

        with col3:
            st.write("🔵 Blue Channel")
            st.image(
                blue_channel,
                use_container_width=True
            )

        # Average channel values
        st.divider()
        st.subheader("6. Average RGB Statistics")

        average_rgb = pixels.mean(axis=(0, 1))

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Average Red",
            f"{average_rgb[0]:.2f}"
        )

        col2.metric(
            "Average Green",
            f"{average_rgb[1]:.2f}"
        )

        col3.metric(
            "Average Blue",
            f"{average_rgb[2]:.2f}"
        )

    else:
        st.info(
            "Upload an image to start investigating its pixels."
        )

    st.stop()




elif page == "🔐 Steganography":

    st.title("🔐 Steganography Lab")

    st.write(
        "Hide secret text inside images and "
        "extract messages from StegaShield images."
    )

    st.divider()

    hide_tab, extract_tab = st.tabs([
        "🔒 Hide Message",
        "🔓 Extract Message"
    ])

    # ---------------- HIDE MESSAGE ----------------

    with hide_tab:

        st.subheader("Hide a Secret Message")

        cover_file = st.file_uploader(
            "Upload a PNG or BMP image",
            type=["png", "bmp"],
            key="hide_image"
        )

        secret_message = st.text_area(
            "Enter your secret message",
            placeholder="Write your message here..."
        )

        password = st.text_input(
            "Set an extraction password",
            type="password",
            placeholder="Enter a password"
        )

        if cover_file is not None:

            cover_image = Image.open(
                io.BytesIO(cover_file.getvalue())
            )

            width, height = cover_image.size

            capacity = max(
                0,
                ((width * height * 3 - 320) // 8) - 16
            ) 

            st.write(
                f"Image dimensions: {width} × {height}"
            )

            st.metric(
                "Maximum message capacity",
                f"{capacity:,} bytes"
            )

            st.write(
                f"Your message size: "
                f"{len(secret_message.encode('utf-8'))} bytes"
            )

            if st.button(
                "Encode Message",
                key="encode_button"
            ):

                if not secret_message:
                    st.warning("Please enter a message.")

                elif not password:
                    st.warning("Please set an extraction password.")

                else:
                    try:
                        encoded_image = hide_message(
                        cover_image,
                        secret_message,
                        password
                    )

                        output = io.BytesIO()

                        encoded_image.save(
                            output,
                            format="PNG"
                        )

                        st.success(
                            "Message successfully encoded!"
                        )

                        st.image(
                            encoded_image,
                            caption="Encoded Stego Image"
                        )

                        st.download_button(
                            "Download Stego Image",
                            data=output.getvalue(),
                            file_name="stegashield_encoded.png",
                            mime="image/png"
                        )

                    except Exception as error:
                        st.error(str(error))

    # ---------------- EXTRACT MESSAGE ----------------

    with extract_tab:

        st.subheader("Extract a Hidden Message")

        stego_file = st.file_uploader(
            "Upload a StegaShield encoded PNG or BMP",
            type=["png", "bmp"],
            key="extract_image"
        )

        extraction_password = st.text_input(
    "Enter extraction password",
    type="password",
    placeholder="Enter the same password used during encoding"
)

        if stego_file is not None:

            if st.button(
                "Extract Message",
                key="extract_button"
            ):

                try:
                    stego_image = Image.open(
                        io.BytesIO(stego_file.getvalue())
                    )

                    extracted_message = extract_message(
                        stego_image,
                        extraction_password
                    )

                    st.success(
                        "Message extracted successfully!"
                    )

                    st.text_area(
                        "Extracted Message",
                        value=extracted_message,
                        height=150
                    )

                except Exception as error:
                    st.error(
                        "Extraction failed: " + str(error)
                    )

    st.divider()

    st.caption(
        "StegaShield LSB Engine | Educational prototype. "
        "This version supports UTF-8 text in PNG/BMP images."
    )

    st.stop()



elif page == "📊 Forensic Reports":

    st.title("📊 Forensic Reports")
    st.caption("Digital evidence summary and file analysis report")

    report = st.session_state.get("latest_report")

    if report is None:
        st.info("No forensic report available. Please upload a file in File Inspector first.")

    else:
        st.success("Forensic report available")

        st.subheader("1. File Information")

        col1, col2, col3 = st.columns(3)

        col1.metric("File Type", report["file_type"])
        col2.metric("File Size", f'{report["file_size"]} bytes')
        col3.metric("Extension", report["extension"])

        st.write("**File Name:**", report["file_name"])
        st.write("**SHA-256 Hash:**")
        st.code(report["sha256"])

        st.divider()

        st.subheader("2. Advanced Forensic Analysis")

        analysis = report.get("analysis", {})

        if analysis:
            import pandas as pd
            import numpy as np

            if "waveform" in analysis:
                st.subheader("Audio Waveform")

                waveform = analysis["waveform"]
                duration = analysis["duration_seconds"]

                wave_df = pd.DataFrame({
                    "Time (seconds)": np.linspace(
                        0, duration, len(waveform)
                    ),
                    "Amplitude": waveform
                })

                st.line_chart(
                    wave_df,
                    x="Time (seconds)",
                    y="Amplitude"
                )

            if "frequencies_hz" in analysis:
                st.subheader("Frequency Spectrum")

                magnitude = np.array(
                    analysis["frequency_spectrum"]
                )

                peak = np.max(magnitude)

                if peak > 0:
                    magnitude_db = 20 * np.log10(
                        np.maximum(magnitude / peak, 1e-6)
                    )
                else:
                    magnitude_db = np.full_like(
                        magnitude, -120, dtype=float
                    )

                spectrum_df = pd.DataFrame({
                    "Frequency (Hz)": analysis["frequencies_hz"],
                    "Magnitude (dB)": magnitude_db
                })

                st.line_chart(
                    spectrum_df,
                    x="Frequency (Hz)",
                    y="Magnitude (dB)"
                )

            with st.expander("Raw Forensic Analysis"):
                st.json(analysis)

        else:
            st.warning(
                "Advanced plugin analysis is not available for this file."
            )

        st.divider()

        st.subheader("3. Export Report")

        report_text = {
            "file_information": {
                "file_name": report["file_name"],
                "file_type": report["file_type"],
                "file_size": report["file_size"],
                "extension": report["extension"],
                "sha256": report["sha256"]
            },
            "analysis": analysis
        }

        import json

        st.download_button(
            label="Download Forensic Report (JSON)",
            data=json.dumps(report_text, indent=4),
            file_name="StegaShield_Forensic_Report.json",
            mime="application/json"
        )

    st.stop()


# ---------------- MAIN DASHBOARD ----------------

st.title("🛡️ StegaShield")
st.subheader("Multi-Format Steganography & Digital Forensics Toolkit")

st.write(
    "Inspect digital files, examine image pixels, "
    "and verify file integrity."
)

st.divider()

# ---------------- FILE UPLOAD ----------------

st.header("📁 File Inspector")

uploaded_file = st.file_uploader(
    "Upload a file for forensic inspection",
    type=[
        "png", "jpg", "jpeg", "bmp",
        "wav", "mp3", "pdf", "txt"
    ]
)

if uploaded_file is not None:

    file_bytes = uploaded_file.getvalue()
    file_name = uploaded_file.name
    extension = Path(file_name).suffix.lower()

    file_size = len(file_bytes)

    # ---------------- HASH GENERATION ----------------

    file_hash = hashlib.sha256(file_bytes).hexdigest()

    # ---------------- FILE TYPE DETECTION ----------------

    if file_bytes.startswith(b"\x89PNG"):
        detected_type = "PNG Image"

    elif file_bytes.startswith(b"\xff\xd8\xff"):
        detected_type = "JPEG Image"

    elif file_bytes.startswith(b"BM"):
        detected_type = "BMP Image"

    elif (
        file_bytes.startswith(b"RIFF")
        and file_bytes[8:12] == b"WAVE"
    ):
        detected_type = "WAV Audio"

    elif file_bytes.startswith(b"%PDF"):
        detected_type = "PDF Document"

    elif file_bytes.startswith(b"ID3") or extension == ".mp3":
        detected_type = "MP3 Audio"

    elif extension == ".txt":
        detected_type = "Text File"

    else:
        detected_type = "Unknown / Unidentified"

    # ---------------- SAVE FORENSIC REPORT DATA ----------------

    st.session_state["latest_report"] = {
        "file_name": file_name,
        "file_type": detected_type,
        "file_size": file_size,
        "extension": extension,
        "sha256": file_hash,
        "analysis": {}
    }

    st.success("File uploaded successfully!")

    # ---------------- GENERAL INFORMATION ----------------

    st.header("1. File Information")

    col1, col2, col3 = st.columns(3)

    col1.metric("File Type", detected_type)
    col2.metric("File Size", f"{file_size:,} bytes")
    col3.metric("Extension", extension.upper())

    st.write("**File Name:**", file_name)

    if detected_type == "Unknown / Unidentified":
        st.warning(
            "The file signature could not be identified "
            "by this basic inspector."
        )

    # ---------------- IMAGE ANALYSIS ----------------

    if detected_type in [
        "PNG Image", "JPEG Image", "BMP Image"
    ]:

        st.header("2. Image Forensics")

        try:
            image = Image.open(io.BytesIO(file_bytes))
            rgb_image = image.convert("RGB")

            width, height = image.size
            pixels = np.array(rgb_image)

            st.image(
                image,
                caption="Uploaded Image",
                use_container_width=True
            )

            # ---------------- PLUGIN-BASED IMAGE ANALYSIS ----------------


            col1, col2, col3 = st.columns(3)

            col1.metric("Width", f"{width} px")
            col2.metric("Height", f"{height} px")
            col3.metric("Image Mode", image.mode)

            st.write("**Pixel Array Shape:**", pixels.shape)

            center_x = width // 2
            center_y = height // 2

            center_pixel = rgb_image.getpixel(
                (center_x, center_y)
            )

            st.subheader("🎨 Pixel Detective")

            col1, col2 = st.columns(2)

            col1.write(
                "Centre Pixel Position:",
                (center_x, center_y)
            )

            col2.write(
                "Centre Pixel RGB:",
                center_pixel
            )

            st.write("Average RGB Values:")

            average_rgb = pixels.mean(axis=(0, 1))

            st.write({
                "Red": round(float(average_rgb[0]), 2),
                "Green": round(float(average_rgb[1]), 2),
                "Blue": round(float(average_rgb[2]), 2)
            })

        except Exception as error:
            st.error(f"Image analysis failed: {error}")

    # ---------------- WAV AUDIO ANALYSIS ----------------

    elif detected_type == "WAV Audio":

        st.header("2. Audio Forensics")

        try:
            with wave.open(
                io.BytesIO(file_bytes), "rb"
            ) as audio:

                channels = audio.getnchannels()
                sample_rate = audio.getframerate()
                frames = audio.getnframes()
                duration = frames / sample_rate

                col1, col2, col3 = st.columns(3)

                col1.metric("Channels", channels)
                col2.metric("Sample Rate", f"{sample_rate} Hz")
                col3.metric("Duration", f"{duration:.2f} sec")

                st.audio(file_bytes, format="audio/wav")

        except Exception as error:
            st.error(f"Audio analysis failed: {error}")

    # ---------------- MP3 AUDIO ----------------

    elif detected_type == "MP3 Audio":

        st.header("2. Audio File")

        st.write("MP3 file detected.")

        st.audio(file_bytes, format="audio/mpeg")

        st.info(
            "Detailed MP3 metadata analysis will be added "
            "in a later development stage."
        )

    # ---------------- PDF DOCUMENT ----------------

    elif detected_type == "PDF Document":

        st.header("2. Document Inspection")

        st.write("PDF document detected successfully.")

        st.info(
            "Detailed PDF metadata and document analysis "
            "will be added in a later development stage."
        )

    # ---------------- TEXT FILE ----------------

    elif detected_type == "Text File":

        st.header("2. Text File Inspection")

        try:
            text_content = file_bytes.decode(
                "utf-8", errors="replace"
            )

            st.metric(
                "Character Count",
                len(text_content)
            )

            st.metric(
                "Line Count",
                len(text_content.splitlines())
            )

            st.info(
                "Text content is not displayed. "
                "Only basic file statistics are shown."
            )

        except Exception as error:
            st.error(f"Text inspection failed: {error}")

    # ---------------- ADVANCED PLUGIN ANALYSIS ----------------

    active_plugin = plugin_manager.get_plugin(extension)

    if active_plugin is not None:

        try:
            with tempfile.NamedTemporaryFile(
                suffix=extension
            ) as temp_file:

                temp_file.write(file_bytes)
                temp_file.flush()

                forensic_result = active_plugin.analyze(
                    Path(temp_file.name)
                )

            # Save result in forensic report
            st.session_state["latest_report"]["analysis"] = forensic_result

            st.divider()
            st.subheader("Advanced Forensic Analysis")

            if extension == ".wav":

                if "waveform" in forensic_result:

                    st.subheader("Audio Waveform")
                    st.line_chart(forensic_result["waveform"])

                if "frequencies_hz" in forensic_result:

                    st.subheader("Frequency Spectrum")

                    spectrum_data = {
                        "Frequency (Hz)": forensic_result["frequencies_hz"],
                        "Magnitude": forensic_result["frequency_spectrum"]
                    }

                    st.line_chart(
                        spectrum_data,
                        x="Frequency (Hz)",
                        y="Magnitude"
                    )

            st.json(forensic_result)

        except Exception as error:
            st.error(f"Plugin analysis failed: {error}")

    else:
        st.info("No dedicated analysis plugin available for this format.")


    # ---------------- FILE INTEGRITY ----------------

    st.divider()

    st.header("3. File Integrity")

    st.write(
        "SHA-256 generates a hash based on the file contents."
    )

    st.code(file_hash)

    st.caption(
        "Save this hash and compare it with a later hash "
        "to check whether the file contents have changed."
    )

    st.success("Basic forensic inspection completed!")
