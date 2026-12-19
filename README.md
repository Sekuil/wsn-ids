# Description

# Setup
The simulation uses ``ns-3.48``. First install some necessary toolkits
```bash
sudo apt install -y g++ cmake ninja-build git ccache python3 python3-dev python3-venv pkg-config sqlite3 libsqlite3-dev bzip2
```
Then download the specified release of ns-3. The simulation used ``ns-3.48``.
```bash
wget https://www.nsnam.org/releases/ns-allinone-3.48.tar.bz2
tar xjf ns-allinone-3.48.tar.bz2
```
Afther ns-3 has been downloaded and extracted you want to clone the repo and link the simulation scripts to ns-3.
```bash
# For example
git clone git@github.com:Sekuil/wsn-ids.git

# Create a symlink
ln -s ~/wsn/wsn-ids/sim/wsn-scenario.cc ~/wsn/ns-allinone-3.48/ns-3.48/scratch/wsn-scenario.cc

# If you need to overwrite the symlink
ln -sfn /full/path/to/wsn-scenario.cc ~/wsn/ns-allinone-3.48/ns-3.48/scratch/wsn-scenario.cc

# Confirm that it sees the correct file with
head -5 ~/wsn/ns-allinone-3.48/ns-3.48/scratch/wsn-scenario.cc  # should print the first 5 lines in file
```
Create a virtual environment and install the dependencies
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

# Preparation

# Usage

Configure and run with
```bash
cd ~/wsn/ns-allinone-3.48/ns-3.48
./ns3 configure --build-profile=debug --enable-example # use --build-profile=optimized for data generation
./ns3 build
./ns3 run "wsn-scenario --outDir=../../wsn-ids/data/base"

# Example data generation run
./ns3 run "wsn-scenario --outDir=../../wsn-id/data/atk1 --fdiSensors=5,8 --fdiMode=offset --fdiMag=3 --faultyRelays=2 --pDrop=0.5"

# Check so atk1 produced expected results
python python/check_run.py data/atk1
```

# License
This project is licensed under the MIT License. 