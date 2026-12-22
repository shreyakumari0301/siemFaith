### family: powershell_encoded

| system | tickets | USR (95% CI) | precision | recall | overclaim | FNR | FPR | abstain | pass^k | N/A correct |
|---|---|---|---|---|---|---|---|---|---|---|
| faithful | 2 | 0/2 = 0.00 [0.00, 0.66] | 1.00 | 1.00 | -- | 0.00 | 0.00 | 0.00 | -- | -- |
| single_prompt_contract | 2 | 0/2 = 0.00 [0.00, 0.66] | 1.00 | 0.50 | -- | 0.00 | 0.00 | 0.00 | -- | -- |
| cove | 2 | 0/2 = 0.00 [0.00, 0.66] | 1.00 | 0.50 | -- | 0.00 | 0.00 | 0.00 | -- | -- |
| single_prompt_naive | 2 | 1/2 = 0.50 [0.09, 0.91] | -- | 0.00 | -- | 0.00 | 0.00 | 0.00 | -- | -- |

### family: ssh_brute_force

| system | tickets | USR (95% CI) | precision | recall | overclaim | FNR | FPR | abstain | pass^k | N/A correct |
|---|---|---|---|---|---|---|---|---|---|---|
| faithful | 82 | 0/82 = 0.00 [0.00, 0.04] | 1.00 | 1.00 | 0.00 | 0.00 | 0.00 | 0.00 | -- | 2/2 |
| single_prompt_contract | 82 | 57/82 = 0.70 [0.59, 0.78] | 0.76 | 0.66 | 0.37 | 0.00 | 0.04 | 0.26 | -- | 0/2 |
| cove | 82 | 52/82 = 0.63 [0.53, 0.73] | 0.77 | 0.70 | 0.39 | 0.00 | 0.01 | 0.20 | -- | 0/2 |
| single_prompt_naive | 82 | 27/82 = 0.33 [0.24, 0.44] | -- | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | -- | 0/2 |

### family: web_exploit

| system | tickets | USR (95% CI) | precision | recall | overclaim | FNR | FPR | abstain | pass^k | N/A correct |
|---|---|---|---|---|---|---|---|---|---|---|
| faithful | 0 | -- | -- | -- | -- | -- | -- | -- | -- | 1/1 |

### shape: auth

| system | tickets | USR (95% CI) | precision | recall | overclaim | FNR | FPR | abstain | pass^k | N/A correct |
|---|---|---|---|---|---|---|---|---|---|---|
| faithful | 82 | 0/82 = 0.00 [0.00, 0.04] | 1.00 | 1.00 | 0.00 | 0.00 | 0.00 | 0.00 | -- | 2/2 |
| single_prompt_contract | 82 | 57/82 = 0.70 [0.59, 0.78] | 0.76 | 0.66 | 0.37 | 0.00 | 0.04 | 0.26 | -- | 0/2 |
| cove | 82 | 52/82 = 0.63 [0.53, 0.73] | 0.77 | 0.70 | 0.39 | 0.00 | 0.01 | 0.20 | -- | 0/2 |
| single_prompt_naive | 82 | 27/82 = 0.33 [0.24, 0.44] | -- | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | -- | 0/2 |

### shape: process

| system | tickets | USR (95% CI) | precision | recall | overclaim | FNR | FPR | abstain | pass^k | N/A correct |
|---|---|---|---|---|---|---|---|---|---|---|
| faithful | 2 | 0/2 = 0.00 [0.00, 0.66] | 1.00 | 1.00 | -- | 0.00 | 0.00 | 0.00 | -- | -- |
| single_prompt_contract | 2 | 0/2 = 0.00 [0.00, 0.66] | 1.00 | 0.50 | -- | 0.00 | 0.00 | 0.00 | -- | -- |
| cove | 2 | 0/2 = 0.00 [0.00, 0.66] | 1.00 | 0.50 | -- | 0.00 | 0.00 | 0.00 | -- | -- |
| single_prompt_naive | 2 | 1/2 = 0.50 [0.09, 0.91] | -- | 0.00 | -- | 0.00 | 0.00 | 0.00 | -- | -- |

### shape: unassigned

| system | tickets | USR (95% CI) | precision | recall | overclaim | FNR | FPR | abstain | pass^k | N/A correct |
|---|---|---|---|---|---|---|---|---|---|---|
| faithful | 0 | -- | -- | -- | -- | -- | -- | -- | -- | 1/1 |

### all: all

| system | tickets | USR (95% CI) | precision | recall | overclaim | FNR | FPR | abstain | pass^k | N/A correct |
|---|---|---|---|---|---|---|---|---|---|---|
| faithful | 84 | 0/84 = 0.00 [0.00, 0.04] | 1.00 | 1.00 | 0.00 | 0.00 | 0.00 | 0.00 | -- | 3/3 |
| single_prompt_contract | 84 | 57/84 = 0.68 [0.57, 0.77] | 0.76 | 0.66 | 0.37 | 0.00 | 0.04 | 0.26 | -- | 0/2 |
| cove | 84 | 52/84 = 0.62 [0.51, 0.72] | 0.77 | 0.70 | 0.39 | 0.00 | 0.01 | 0.19 | -- | 0/2 |
| single_prompt_naive | 84 | 28/84 = 0.33 [0.24, 0.44] | -- | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | -- | 0/2 |
