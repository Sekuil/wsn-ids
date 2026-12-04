# Description

# Setup
The simulation uses ``ns-3.48``. First install some useful toolkits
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
ln -s wsn-ids/sim ns-allinone-3.48/ns-3.48/scratch/wsn-ids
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
./ns3 configure --build-profile=debug --enable-examples --enable-tests
./ns3 build  # this takes a while
./ns3 run hello-simulator
```

# License
This project is licensed under the MIT License. 