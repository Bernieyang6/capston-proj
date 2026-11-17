# Representative prediction changes
Seed 0, first scenario/second in each difficult-phase correction/new-error stratum, plus first supported example if present. These are deterministic illustrations, not a prevalence sample. Selection rules were frozen before fitting.

## targeted: cracking correction — fox 1642509610

dnsteal → cracking; selection `first`. Stratum size 41; 11 have added evidence. Current observations 6, history 15. Current descriptions: {'Dovecot Authentication Success.': 6}.

Nonzero additions: `{}`. No added feature is nonzero. The changed prediction reflects a retrained decision function, not newly observed local evidence.

Source anchors: `data/raw/ait_ads/fox_wazuh.json:446619`, `data/raw/ait_ads/fox_wazuh.json:446620`, `data/raw/ait_ads/fox_wazuh.json:446621`, `data/raw/ait_ads/fox_wazuh.json:446622`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted: cracking correction — harrison 1644307001

reverse_shell → cracking; selection `first_with_added_evidence`. Stratum size 41; 11 have added evidence. Current observations 3, history 2. Current descriptions: {'Dovecot Authentication Success.': 3}.

Nonzero additions: `{'history_decoded_request_seen': 1.0}`. Added observations are present, but a prediction change does not establish causal attribution to an individual feature. Requests establish intent only; CPU measurements do not establish process identity.

Source anchors: `data/raw/ait_ads/harrison_aminer.json:10084`, `data/raw/ait_ads/harrison_aminer.json:10085`, `data/raw/ait_ads/harrison_wazuh.json:569401`, `data/raw/ait_ads/harrison_wazuh.json:569402`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted: cracking new_error — fox 1642509554

cracking → dnsteal; selection `first`. Stratum size 12; 1 have added evidence. Current observations 3, history 5. Current descriptions: {'Dovecot Authentication Success.': 3}.

Nonzero additions: `{'history_decoded_request_seen': 1.0, 'history_hash_crack_request': 1.0}`. Added observations are present, but a prediction change does not establish causal attribution to an individual feature. Requests establish intent only; CPU measurements do not establish process identity.

Source anchors: `data/raw/ait_ads/fox_aminer.json:10410`, `data/raw/ait_ads/fox_wazuh.json:446600`, `data/raw/ait_ads/fox_wazuh.json:446601`, `data/raw/ait_ads/fox_wazuh.json:446602`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted: cracking new_error — fox 1642509554

cracking → dnsteal; selection `first_with_added_evidence`. Stratum size 12; 1 have added evidence. Current observations 3, history 5. Current descriptions: {'Dovecot Authentication Success.': 3}.

Nonzero additions: `{'history_decoded_request_seen': 1.0, 'history_hash_crack_request': 1.0}`. Added observations are present, but a prediction change does not establish causal attribution to an individual feature. Requests establish intent only; CPU measurements do not establish process identity.

Source anchors: `data/raw/ait_ads/fox_aminer.json:10410`, `data/raw/ait_ads/fox_wazuh.json:446600`, `data/raw/ait_ads/fox_wazuh.json:446601`, `data/raw/ait_ads/fox_wazuh.json:446602`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted: network_scans correction — harrison 1644303986

dnsteal → network_scans; selection `first`. Stratum size 6; 0 have added evidence. Current observations 11, history 4. Current descriptions: {'Dovecot Authentication Success.': 3, 'Suricata: Alert - SURICATA TLS invalid handshake message': 2, 'IDS event.': 4, 'Suricata: Alert - SURICATA TLS invalid record/traffic': 2}.

Nonzero additions: `{}`. No added feature is nonzero. The changed prediction reflects a retrained decision function, not newly observed local evidence.

Source anchors: `data/raw/ait_ads/harrison_wazuh.json:152020`, `data/raw/ait_ads/harrison_wazuh.json:152021`, `data/raw/ait_ads/harrison_wazuh.json:152022`, `data/raw/ait_ads/harrison_wazuh.json:152023`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted: network_scans new_error — wheeler 1643528188

network_scans → dnsteal; selection `first`. Stratum size 1; 0 have added evidence. Current observations 80, history 56. Current descriptions: {'Suricata: Alert - SURICATA TLS invalid handshake message': 20, 'Suricata: Alert - SURICATA TLS invalid record/traffic': 20, 'IDS event.': 40}.

Nonzero additions: `{}`. No added feature is nonzero. The changed prediction reflects a retrained decision function, not newly observed local evidence.

Source anchors: `data/raw/ait_ads/wheeler_wazuh.json:151208`, `data/raw/ait_ads/wheeler_wazuh.json:151209`, `data/raw/ait_ads/wheeler_wazuh.json:151210`, `data/raw/ait_ads/wheeler_wazuh.json:151211`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted: reverse_shell correction — fox 1642511658

webshell → reverse_shell; selection `first`. Stratum size 8; 8 have added evidence. Current observations 1, history 0. Current descriptions: {'AMiner: High entropy in Apache Access request.': 1}.

Nonzero additions: `{'current_decoded_request_seen': 1.0, 'current_shell_tcp_request': 1.0}`. Added observations are present, but a prediction change does not establish causal attribution to an individual feature. Requests establish intent only; CPU measurements do not establish process identity.

Source anchors: `data/raw/ait_ads/fox_aminer.json:10415`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted: reverse_shell correction — fox 1642511658

webshell → reverse_shell; selection `first_with_added_evidence`. Stratum size 8; 8 have added evidence. Current observations 1, history 0. Current descriptions: {'AMiner: High entropy in Apache Access request.': 1}.

Nonzero additions: `{'current_decoded_request_seen': 1.0, 'current_shell_tcp_request': 1.0}`. Added observations are present, but a prediction change does not establish causal attribution to an individual feature. Requests establish intent only; CPU measurements do not establish process identity.

Source anchors: `data/raw/ait_ads/fox_aminer.json:10415`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted: reverse_shell new_error — harrison 1644309372

reverse_shell → network_scans; selection `first`. Stratum size 1; 0 have added evidence. Current observations 8, history 4. Current descriptions: {'IDS event.': 4, 'Suricata: Alert - SURICATA TLS invalid handshake message': 2, 'Suricata: Alert - SURICATA TLS invalid record/traffic': 2}.

Nonzero additions: `{}`. No added feature is nonzero. The changed prediction reflects a retrained decision function, not newly observed local evidence.

Source anchors: `data/raw/ait_ads/harrison_wazuh.json:570652`, `data/raw/ait_ads/harrison_wazuh.json:570653`, `data/raw/ait_ads/harrison_wazuh.json:570654`, `data/raw/ait_ads/harrison_wazuh.json:570655`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted_capacity: cracking correction — fox 1642509758

dnsteal → cracking; selection `first`. Stratum size 36; 10 have added evidence. Current observations 16, history 3. Current descriptions: {'Suricata: Alert - SURICATA TLS invalid handshake message': 4, 'IDS event.': 8, 'Suricata: Alert - SURICATA TLS invalid record/traffic': 4}.

Nonzero additions: `{}`. No added feature is nonzero. The changed prediction reflects a retrained decision function, not newly observed local evidence.

Source anchors: `data/raw/ait_ads/fox_wazuh.json:446664`, `data/raw/ait_ads/fox_wazuh.json:446665`, `data/raw/ait_ads/fox_wazuh.json:446666`, `data/raw/ait_ads/fox_wazuh.json:446667`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted_capacity: cracking correction — harrison 1644307001

reverse_shell → cracking; selection `first_with_added_evidence`. Stratum size 36; 10 have added evidence. Current observations 3, history 2. Current descriptions: {'Dovecot Authentication Success.': 3}.

Nonzero additions: `{'history_decoded_request_seen': 1.0}`. Added observations are present, but a prediction change does not establish causal attribution to an individual feature. Requests establish intent only; CPU measurements do not establish process identity.

Source anchors: `data/raw/ait_ads/harrison_aminer.json:10084`, `data/raw/ait_ads/harrison_aminer.json:10085`, `data/raw/ait_ads/harrison_wazuh.json:569401`, `data/raw/ait_ads/harrison_wazuh.json:569402`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted_capacity: cracking new_error — fox 1642509803

cracking → dnsteal; selection `first`. Stratum size 14; 0 have added evidence. Current observations 1, history 3. Current descriptions: {'ClamAV database update': 1}.

Nonzero additions: `{}`. No added feature is nonzero. The changed prediction reflects a retrained decision function, not newly observed local evidence.

Source anchors: `data/raw/ait_ads/fox_wazuh.json:446729`, `data/raw/ait_ads/fox_wazuh.json:446730`, `data/raw/ait_ads/fox_wazuh.json:446731`, `data/raw/ait_ads/fox_wazuh.json:446732`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted_capacity: network_scans correction — harrison 1644304244

reverse_shell → network_scans; selection `first`. Stratum size 6; 0 have added evidence. Current observations 4, history 4. Current descriptions: {'IDS event.': 2, 'Suricata: Alert - ET INFO Observed DNS Query to .biz TLD': 2}.

Nonzero additions: `{}`. No added feature is nonzero. The changed prediction reflects a retrained decision function, not newly observed local evidence.

Source anchors: `data/raw/ait_ads/harrison_wazuh.json:152161`, `data/raw/ait_ads/harrison_wazuh.json:152162`, `data/raw/ait_ads/harrison_wazuh.json:152163`, `data/raw/ait_ads/harrison_wazuh.json:152164`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted_capacity: network_scans new_error — fox 1642507625

network_scans → dnsteal; selection `first`. Stratum size 1; 0 have added evidence. Current observations 16, history 16. Current descriptions: {'Suricata: Alert - SURICATA TLS invalid record/traffic': 4, 'IDS event.': 8, 'Suricata: Alert - SURICATA TLS invalid handshake message': 4}.

Nonzero additions: `{}`. No added feature is nonzero. The changed prediction reflects a retrained decision function, not newly observed local evidence.

Source anchors: `data/raw/ait_ads/fox_wazuh.json:35415`, `data/raw/ait_ads/fox_wazuh.json:35416`, `data/raw/ait_ads/fox_wazuh.json:35417`, `data/raw/ait_ads/fox_wazuh.json:35418`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted_capacity: reverse_shell correction — fox 1642511658

webshell → reverse_shell; selection `first`. Stratum size 7; 7 have added evidence. Current observations 1, history 0. Current descriptions: {'AMiner: High entropy in Apache Access request.': 1}.

Nonzero additions: `{'current_decoded_request_seen': 1.0, 'current_shell_tcp_request': 1.0}`. Added observations are present, but a prediction change does not establish causal attribution to an individual feature. Requests establish intent only; CPU measurements do not establish process identity.

Source anchors: `data/raw/ait_ads/fox_aminer.json:10415`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted_capacity: reverse_shell correction — fox 1642511658

webshell → reverse_shell; selection `first_with_added_evidence`. Stratum size 7; 7 have added evidence. Current observations 1, history 0. Current descriptions: {'AMiner: High entropy in Apache Access request.': 1}.

Nonzero additions: `{'current_decoded_request_seen': 1.0, 'current_shell_tcp_request': 1.0}`. Added observations are present, but a prediction change does not establish causal attribution to an individual feature. Requests establish intent only; CPU measurements do not establish process identity.

Source anchors: `data/raw/ait_ads/fox_aminer.json:10415`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.

## targeted_capacity: reverse_shell new_error — harrison 1644309372

reverse_shell → dnsteal; selection `first`. Stratum size 1; 0 have added evidence. Current observations 8, history 4. Current descriptions: {'IDS event.': 4, 'Suricata: Alert - SURICATA TLS invalid handshake message': 2, 'Suricata: Alert - SURICATA TLS invalid record/traffic': 2}.

Nonzero additions: `{}`. No added feature is nonzero. The changed prediction reflects a retrained decision function, not newly observed local evidence.

Source anchors: `data/raw/ait_ads/harrison_wazuh.json:570652`, `data/raw/ait_ads/harrison_wazuh.json:570653`, `data/raw/ait_ads/harrison_wazuh.json:570654`, `data/raw/ait_ads/harrison_wazuh.json:570655`. Full context locators and raw records are retained in `cases.json` and `case_evidence.jsonl.gz`.
