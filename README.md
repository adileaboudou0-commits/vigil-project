# Vigil : détecteur d'arnaques (Sprint 1)

Faire tourner les tests : `cd backend && python3 -m unittest discover tests`
Lancer l'API : `cd backend && pip install -r requirements.txt && uvicorn app.main:app --reload` puis ouvrir http://localhost:8000/docs

## État
Fait : moteur d'analyse (message, URL, numéro), API v1, en-têtes de sécurité, tests, Docker.
Pas encore fait : comptes et 2FA, base de données, vraies sources de menaces, IA, appli mobile, signalements, alertes, i18n, paiements.

## Feuille de route
- Sprint 2 : PostgreSQL, authentification (JWT + 2FA), limitation de débit, journalisation, Safe Browsing / WHOIS / certificat SSL.
- Sprint 3 : signalements communautaires et réputation, modération, analyse d'images.
- Sprint 4 : IA (analyse de messages par modèle de langage, assistant), i18n (FR, EN, AR).
- Sprint 5 : appli Expo (React Native) pour Android, iOS et Web, notifications push.
- Sprint 6 : RGPD (consentement, export, suppression), audit de sécurité externe, publication sur les stores.

## Ce que seul le fondateur peut faire
Comptes développeur Apple et Google, clés API des services tiers, mentions légales/RGPD relues par un juriste, audit de sécurité.
