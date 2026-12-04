"""Optional local Whisper subprocess adapter; speech never authorizes operations."""
import base64, binascii, io, os, subprocess, tempfile, time, wave
from pathlib import Path
from threading import BoundedSemaphore

MAX_BYTES = 1_000_000
MAX_BODY = 1_350_000
SLOT = BoundedSemaphore(1)

class SpeechUnavailable(RuntimeError): pass


def validate(raw):
    if not isinstance(raw, bytes) or not 44 <= len(raw) <= MAX_BYTES:
        raise ValueError('Invalid WAV size')
    try:
        with wave.open(io.BytesIO(raw), 'rb') as w:
            if (w.getnchannels(), w.getsampwidth(), w.getframerate(), w.getcomptype()) != (1, 2, 16000, 'NONE'):
                raise ValueError('Use mono 16-bit PCM WAV at 16000 Hz')
            frames = w.getnframes()
            if not 1600 <= frames <= 480000:
                raise ValueError('Audio duration must be 0.1–30 seconds')
            pcm = w.readframes(frames)
            if len(pcm) != frames * 2:
                raise ValueError('Truncated WAV')
            if not any(pcm): raise ValueError('Silent audio')
            # Rebuild a canonical WAV rather than passing arbitrary chunks to native code.
            buf = io.BytesIO()
            with wave.open(buf, 'wb') as out:
                out.setparams((1, 2, 16000, frames, 'NONE', 'not compressed'))
                out.writeframes(pcm)
            return buf.getvalue(), frames / 16000
    except (wave.Error, EOFError) as exc:
        raise ValueError('Invalid PCM WAV') from exc


def decode(encoded):
    if not isinstance(encoded, str) or len(encoded) > 1_333_336: raise ValueError('Invalid audio encoding')
    try: return base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as exc: raise ValueError('Invalid base64 audio') from exc


def transcribe(raw):
    canonical, duration = validate(raw)
    exe = Path(os.environ.get('VS_WHISPER_EXE', 'tools/whisper-cli.exe')).resolve()
    model = Path(os.environ.get('VS_WHISPER_MODEL', 'models/ggml-tiny.en.bin')).resolve()
    if not exe.is_file() or not model.is_file():
        raise SpeechUnavailable('Local Whisper executable or model is missing')
    if not SLOT.acquire(blocking=False): raise SpeechUnavailable('Speech worker busy; retry later')
    try:
        start = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix='vs-asr-') as tmp:
            p = Path(tmp); audio=p/'audio.wav'; audio.write_bytes(canonical); output=p/'result'
            try:
                subprocess.run([str(exe), '-m', str(model), '-f', str(audio), '-l', 'en', '-t', '2', '-ng', '-nt', '-otxt', '-of', str(output)], cwd=exe.parent, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=True)
                text = output.with_suffix('.txt').read_text(encoding='utf-8').strip()
            except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
                raise SpeechUnavailable('Local transcription failed or timed out') from exc
            if not text or len(text)>4000: raise SpeechUnavailable('Empty or oversized transcription; review audio')
        elapsed = time.perf_counter()-start
        return dict(transcript=text, audio_seconds=duration, transcription_seconds=round(elapsed,4), real_time_factor=round(elapsed/duration,4), backend='whisper.cpp', asr_confidence=None, review_required=True, authorization_changed=False)
    finally: SLOT.release()


def main():
    import argparse, json
    from .live import Demo
    parser=argparse.ArgumentParser(); parser.add_argument('wav'); parser.add_argument('--speaker',choices=['customer','agent'],default='customer'); args=parser.parse_args()
    with open(args.wav,'rb') as f: raw=f.read(MAX_BYTES+1)
    try:
        result=transcribe(raw); result['audit']=Demo().audit(result['transcript'],args.speaker)
    except (ValueError,SpeechUnavailable) as exc: parser.exit(1,f'ESCALATE: {exc}\n')
    print(json.dumps(result,indent=2))

if __name__=='__main__': main()
