# LoginShield delivery demo — working notes

This is the local task-portal copy, not yet a complete submission.

## Observed locally on 22 December 2026
- `.venv/bin/python -m pytest -q`: 20 passed. Tests use temporary databases and test keys.
- `docker build -t myapp:v1 .` succeeded. `docker run --rm myapp:v1 ls -a` did not list `.env`.
- `docker run -p 127.0.0.1:5001:5000 --env-file .env myapp:v1` loaded the portal. Host port 5000 was occupied, so 5001 was used.
- `kubectl apply -f deployment.yaml -f service.yaml` created the deployment and service on Docker Desktop. Two Pods were Running.
- `kubectl port-forward service/loginshield-task 5002:5000` opened the portal at http://127.0.0.1:5002.
- Deleting one Pod caused a new Pod to start; `kubectl get pods -l app=loginshield-task` showed the old Pod terminating and its replacement Running.
- The image also passed 20 tests without an `.env` present when tests were mounted read-only.

## Reproduce the local demo
Build the image, prepare a private unquoted `.env` from `.env.example`, and run the Docker command above. Never commit or submit `.env` or the SQLite databases.
For Kubernetes, create `loginshield-task-secret` in the default namespace with fresh demo-only `SECRET_KEY` and `FERNET_KEY`, then apply the manifests. The tested secret was generated in the cluster, not stored in a project file.
Use `kubectl get pods -l app=loginshield-task -w` in one terminal and `kubectl delete pod <pod-name>` in another. Port-forward may need restarting if its selected Pod is deleted.

## Remaining before submission
GitHub history, partner collaboration and reviews, repository secret, main ruleset, required check, rejected direct push, failing-PR check and masked-secret log are not yet demonstrated for this copy. Capture real screenshots of those results and add the repository link to the report. Both partners must make and explain their own commits and reviews.
The screenshots on the Desktop show local test, clean-image and Pod-replacement evidence. Add the relevant commands and screenshots to a report of at most two pages; complete the AI log honestly.

## Remaining risk
Each replica has its own ephemeral SQLite database. State can diverge between Pods and is lost when a Pod is replaced. The Flask development server and seeded demo accounts are for the lab, not production.

## Fresh local Kubernetes secret
In a new demo namespace where the secret does not exist, this command generates unique keys without writing them into the project. It requires the local `.venv` and does not print their values:

`kubectl create secret generic loginshield-task-secret --from-literal=SECRET_KEY="$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))')" --from-literal=FERNET_KEY="$(.venv/bin/python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"`

The Deployment reads the two values from this Secret as environment variables. Kubernetes Secrets are not an encrypted vault by default; restrict access to the cluster. Do not show the values in screenshots.