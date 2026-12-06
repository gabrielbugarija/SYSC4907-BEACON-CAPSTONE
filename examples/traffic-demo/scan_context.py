"""Passive horizontal TCP scan evidence from initial SYN packets at one sensor."""
from collections import OrderedDict
from functools import cache
import json
from math import exp, log2
from pathlib import Path


class HostFanout:
    """Remember recent distinct destinations for each source and destination port."""

    def __init__(self, window_us=60_000_000, max_hosts=16, max_groups=4096):
        if min(window_us, max_hosts, max_groups) <= 0:
            raise ValueError("Window, host limit and group limit must be positive")
        self.window_us = window_us
        self.max_hosts = max_hosts
        self.max_groups = max_groups
        self.groups = OrderedDict()
        self.clock_us = 0

    def observe(self, time_us, source, destination, destination_port):
        """Return the capped distinct peer count after this opening SYN, in sensor time."""
        # PCAPs can have small time reversals. Ignore late evidence.
        if time_us < self.clock_us:
            return None
        self.clock_us = time_us
        key = (source, destination_port)
        hosts = self.groups.get(key)
        if hosts is None:
            if len(self.groups) == self.max_groups:
                self.groups.popitem(last=False)
            hosts = self.groups[key] = OrderedDict()
        self.groups.move_to_end(key)
        cutoff = time_us - self.window_us
        while hosts and next(iter(hosts.values())) < cutoff:
            hosts.popitem(last=False)
        hosts[destination] = time_us
        hosts.move_to_end(destination)
        if len(hosts) > self.max_hosts:
            hosts.popitem(last=False)
        return len(hosts)

    def features(self, time_us, source, destination, port):
        same_service = self.observe(time_us, source, destination, port)
        if same_service is None:
            return None
        all_services = self.observe(time_us, source, destination, None)
        return all_services, same_service


@cache
def fitted_model():
    return json.loads(Path(__file__).with_name("scan_model.json").read_text())


def scan_score(peers, saw_syn_ack):
    if peers is None:
        return None
    total, service = peers
    # Attribute a horizontal scan to this connection only when its service repeats
    # across destinations. A busy source can open unrelated connections as well.
    if total < 2 or service < 2:
        return 0.0
    model = fitted_model()
    across_hosts, by_service, handshake = model["coefficients"]
    logit = (model["intercept"] + across_hosts * log2(total) + by_service * log2(service)
             + handshake * saw_syn_ack)
    return 1 / (1 + exp(-logit))
