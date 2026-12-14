"""Read-size and process footprint evidence for the disposable Docker drill."""
import gzip
import json
import os
import platform
import re
import subprocess
import sys
import time

CHUNK = 1024 * 1024


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True)


def compressed_image_size(image):
    # Stream the archive out of Docker; do not keep a copy on the runner.
    total = 0

    class Counter:
        def write(self, value):
            nonlocal total
            total += len(value)
            return len(value)

    with subprocess.Popen(["docker", "image", "save", image], stdout=subprocess.PIPE) as process:
        with gzip.GzipFile(fileobj=Counter(), mode="wb", mtime=0) as archive:
            for block in iter(lambda: process.stdout.read(CHUNK), b""):
                archive.write(block)
        if process.wait():
            raise RuntimeError("docker image save failed")
    return total


def proc_fields(stat, status):
    # Linux comm is delimited by parentheses and can contain spaces.
    fields = stat.rsplit(") ", 1)[1].split()
    ticks = int(fields[11]) + int(fields[12])
    memory = dict(re.findall(r"^(VmRSS|VmHWM):\s*(\d+)\s+kB$", status, re.MULTILINE))
    return ticks, int(memory["VmRSS"]) * 1024, int(memory["VmHWM"]) * 1024


def sample(service):
    info = docker("compose", "exec", "-T", service, "cat", "/proc/1/stat", "/proc/1/status")
    stat, status = info.split("\n", 1)
    return proc_fields(stat, status)


def profile(name, services, idle):
    def timestamped(service):
        ticks, rss, peak = sample(service)
        return time.monotonic(), ticks, rss, peak

    before = {service: timestamped(service) for service in services}
    if idle:
        time.sleep(idle)
        after = {service: timestamped(service) for service in services}
    else:
        after = before
    clock_ticks = os.sysconf("SC_CLK_TCK")
    processes = []
    for service, (time_after, ticks, rss, peak) in after.items():
        row = {"service":service, "rss_bytes":rss, "high_water_rss_bytes":peak}
        if idle:
            time_before, ticks_before, *_ = before[service]
            elapsed = time_after - time_before
            row.update(sample_interval_seconds=elapsed,
                       average_cpu_percent_of_one_core=100*(ticks-ticks_before)/(clock_ticks*elapsed))
        processes.append(row)
    return {"phase":name,"processes":processes}



def main():
    phase, *args = sys.argv[1:]
    if phase == "image":
        image, build_seconds = args
        row = {"phase":phase, "platform":platform.platform(),
               "available_logical_cpus":len(os.sched_getaffinity(0)),
               "docker_version":docker("version","--format","{{.Server.Version}}").strip(),
               "build_elapsed_seconds":float(build_seconds),
               "image_size_bytes":int(docker("image","inspect","--format","{{.Size}}",image)),
               "gzip_docker_archive_bytes":compressed_image_size(image)}
    else:
        delay, *services = args
        row = profile(phase, services, float(delay))
    print(json.dumps(row, sort_keys=True))


if __name__ == "__main__":
    main()
