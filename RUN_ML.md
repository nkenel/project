# Running the ML module on two Kali VMs

## Victim VM (runs the IDS)
    sudo apt install python3-netfilterqueue python3-scapy ipset
    python3 -m venv --system-site-packages venv
    ./venv/bin/pip install xgboost scikit-learn pandas numpy joblib
    ./venv/bin/python train_model.py        # required: the features changed
    ./venv/bin/python test_ml_pipeline.py

Terminal 1:

    sudo python3 -m http.server 80

Terminal 2:

    sudo ./venv/bin/python main_ids.py

Terminal 3, after the IDS has started (-A keeps the ban rule above these):

    sudo iptables -A INPUT  -p tcp -j NFQUEUE --queue-num 1 --queue-bypass
    sudo iptables -A OUTPUT -p tcp --sport 80 -j NFQUEUE --queue-num 1 --queue-bypass

## Attacker VM
    curl http://VICTIM_IP/                          # normal: expect no ML-ALERT
    ab -n 500 -c 50 http://VICTIM_IP/               # HTTP flood: watch for ML-ALERT

Undo afterwards with the same iptables commands, using -D instead of -A.
