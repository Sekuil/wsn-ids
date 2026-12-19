"""Sanity check of one wsn-scenario run.   

Usage: python check_run.py <outDir>

Compares what the sink saw (sink_visible/) against the ground truth (ground_truth/).
This script is for verification purposes.
"""
import sys
import pandas as pd

d = sys.argv[1]
gt, sv = f"{d}/ground_truth", f"{d}/sink_visible"

cfg = pd.read_csv(f"{gt}/run_config.csv").set_index("key")["value"]
nodes = pd.read_csv(f"{gt}/nodes.csv")
tx = pd.read_csv(f"{gt}/sensor_tx.csv")
net = pd.read_csv(f"{gt}/net_events.csv")
rt = pd.read_csv(f"{gt}/routes.csv")
rx = pd.read_csv(f"{sv}/sink_rx.csv")

print("Attackers :", nodes[nodes.fdi_sensor == 1].id.tolist(),
      "| faulty relays:", nodes[nodes.faulty_relay == 1].id.tolist())

# Delivery per sensor, before and after the fault starts
fault_start = float(cfg["faultStart"])
m = tx.merge(rx[["sensor", "seq"]].assign(delivered=1), on=["sensor", "seq"], how="left")
m["delivered"] = m["delivered"].fillna(0)
m["phase"] = (m.time >= fault_start).map({False: "before", True: "after"})
print("\nPDR per sensor (before / after faultStart):")
print(m.pivot_table(index="sensor", columns="phase", values="delivered", aggfunc="mean").round(3))

# Sink data must match what sensors sent (nothing invented, nothing altered in flight)
j = rx.merge(tx, on=["sensor", "seq"])
print("\nValue mismatches sink vs sensor_tx:", int((abs(j.value - j.sent_value) > 1e-6).sum()))

# Hop count from TTL must equal (number of FWD events + 1)
fwd = net[net.event == "FWD"].groupby(["sensor", "seq"]).size().rename("n_fwd").reset_index()
h = rx.merge(fwd, on=["sensor", "seq"], how="left").fillna({"n_fwd": 0})
print("Hop-count mismatches (TTL vs forward events):", int((h.hops != h.n_fwd + 1).sum()))

# Paths actually used
paths = (net[net.event == "FWD"].sort_values("time")
         .groupby(["sensor", "seq"])["node"].apply(lambda s: "->".join(map(str, s)))
         .rename("path").reset_index())
print("\nPaths used per sensor:")
print(paths.groupby("sensor")["path"].agg(lambda s: s.value_counts().to_dict()))

# Faults and drops
print("\nFAULT_DROP per node:", net[net.event == "FAULT_DROP"].groupby("node").size().to_dict())
print("Other IP drops     :", int((net.event == "DROP").sum()))
print("FDI packets sent   :", int(tx.fdi_active.sum()))

# OLSR's final view 
print("\nOLSR routes at the end of the run:")
print(rt[rt.time == rt.time.max()].to_string(index=False))
