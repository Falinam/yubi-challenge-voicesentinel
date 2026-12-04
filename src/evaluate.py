"""One-command sample evaluation; nonzero exit on safety-test failure."""
import subprocess, sys, time

def main():
    start=time.perf_counter()
    for args in [('-m','unittest','discover','-v'),('-m','src.stress','--calls','1000','--workers','4','--trials','3'),('-m','src.hardened','--calls','128','--workers','4','--output','phase17_sample.json'),('-m','src.hardened','--http','--calls','16','--workers','4','--output','phase17_http_sample.json')]:
        subprocess.run([sys.executable,*args],check=True)
    print(f'Sample evaluation elapsed: {time.perf_counter()-start:.3f} seconds')
if __name__=='__main__': main()
