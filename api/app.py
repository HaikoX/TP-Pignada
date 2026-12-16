"""API de suivi des livraisons de Pignada Logistique (version d'entraînement).

ATTENTION : cette application contient des failles de sécurité volontaires.
Elle sert uniquement à l'entraînement, en local, avec des données fictives.
Ne jamais l'exposer sur un réseau.
"""

import os
from functools import wraps

import boto3
import psycopg
from flask import Flask, g, jsonify, render_template, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]

DATABASE_URL = os.environ["DATABASE_URL"]
S3_ENDPOINT = os.environ["S3_ENDPOINT"]
S3_BUCKET = os.environ.get("S3_BUCKET", "pignada-preuves")

jetons = URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="pignada-jeton")
DUREE_JETON = 8 * 3600


def connexion_base():
    return psycopg.connect(DATABASE_URL)


def client_s3():
    return boto3.client(
        "s3",
        endpoint_url=S3_ENDPOINT,
        aws_access_key_id=os.environ["S3_ACCESS_KEY"],
        aws_secret_access_key=os.environ["S3_SECRET_KEY"],
        region_name="us-east-1",
    )


def authentification_requise(fonction):
    """Vérifie que la requête porte un jeton valide (en-tête Authorization: Bearer)."""

    @wraps(fonction)
    def verification(*args, **kwargs):
        entete = request.headers.get("Authorization", "")
        if not entete.startswith("Bearer "):
            return jsonify(erreur="Jeton manquant"), 401
        try:
            g.utilisateur = jetons.loads(entete[7:], max_age=DUREE_JETON)
        except SignatureExpired:
            return jsonify(erreur="Jeton expiré"), 401
        except BadSignature:
            return jsonify(erreur="Jeton invalide"), 401
        return fonction(*args, **kwargs)

    return verification


@app.get("/")
def accueil():
    return render_template("index.html")


@app.get("/api/sante")
def sante():
    return jsonify(statut="ok", service="api-pignada")


@app.get("/api/suivi")
def suivi():
    """Suivi d'un colis par son numéro, pour les clients."""
    numero = request.args.get("numero", "")
    requete = (
        "SELECT numero, statut, ville, date_prevue::text "
        "FROM livraisons WHERE numero = %s"
    )
    try:
        with connexion_base() as base:
            lignes = base.execute(requete, (numero,)).fetchall()
    except psycopg.Error as erreur:
        return jsonify(erreur=str(erreur).strip()), 500
    if not lignes:
        return jsonify(erreur="Aucun colis ne correspond à ce numéro"), 404
    return jsonify(
        resultats=[
            {"numero": l[0], "statut": l[1], "ville": l[2], "date_prevue": l[3]}
            for l in lignes
        ]
    )


@app.post("/api/connexion")
def connexion():
    """Connexion des chauffeurs et des administrateurs : renvoie un jeton."""
    donnees = request.get_json(silent=True) or {}
    identifiant = donnees.get("identifiant", "")
    mot_de_passe = donnees.get("mot_de_passe", "")
    with connexion_base() as base:
        ligne = base.execute(
            "SELECT id, identifiant, mot_de_passe_hash, role, nom "
            "FROM utilisateurs WHERE identifiant = %s",
            (identifiant,),
        ).fetchone()
    if ligne is None or not check_password_hash(ligne[2], mot_de_passe):
        return jsonify(erreur="Identifiant ou mot de passe incorrect"), 401
    jeton = jetons.dumps({"id": ligne[0], "identifiant": ligne[1], "role": ligne[3]})
    return jsonify(jeton=jeton, role=ligne[3], nom=ligne[4])


@app.get("/api/livraisons")
@authentification_requise
def mes_livraisons():
    """Liste des livraisons du chauffeur connecté."""
    with connexion_base() as base:
        lignes = base.execute(
            "SELECT l.numero, l.statut, c.nom, c.adresse, l.ville, l.date_prevue::text "
            "FROM livraisons l JOIN clients c ON c.id = l.client_id "
            "WHERE l.chauffeur_id = %s ORDER BY l.date_prevue, l.numero",
            (g.utilisateur["id"],),
        ).fetchall()
    return jsonify(
        livraisons=[
            {
                "numero": l[0],
                "statut": l[1],
                "client": l[2],
                "adresse": l[3],
                "ville": l[4],
                "date_prevue": l[5],
            }
            for l in lignes
        ]
    )


@app.post("/api/livraisons/<numero>/valider")
@authentification_requise
def valider_livraison(numero):
    """Validation d'une livraison par un chauffeur, avec la photo de preuve."""
    photo = request.files.get("photo")
    if photo is None or photo.filename == "":
        return jsonify(erreur="Photo de preuve manquante (champ « photo »)"), 400
    extension = os.path.splitext(photo.filename)[1].lower() or ".jpg"
    cle = f"photos/{numero}{extension}"
    with connexion_base() as base:
        ligne = base.execute(
            "SELECT id FROM livraisons WHERE numero = %s AND chauffeur_id = %s",
            (numero, g.utilisateur["id"]),
        ).fetchone()
        if ligne is None:
            return jsonify(erreur="Livraison inconnue ou attribuée à un autre chauffeur"), 404
        client_s3().upload_fileobj(
            photo, S3_BUCKET, cle, ExtraArgs={"ContentType": photo.mimetype}
        )
        base.execute(
            "UPDATE livraisons SET statut = 'livrée', date_livraison = now(), "
            "photo_cle = %s WHERE id = %s",
            (cle, ligne[0]),
        )
    return jsonify(message="Livraison validée", numero=numero, photo=cle)


@app.get("/api/livraisons/<numero>/bon")
@authentification_requise
def lien_bon(numero):
    """Renvoie l'emplacement du bon de livraison scanné dans le stockage objet."""
    with connexion_base() as base:
        ligne = base.execute(
            "SELECT bon_cle FROM livraisons WHERE numero = %s", (numero,)
        ).fetchone()
    if ligne is None or ligne[0] is None:
        return jsonify(erreur="Aucun bon de livraison pour ce numéro"), 404
    return jsonify(numero=numero, compartiment=S3_BUCKET, cle=ligne[0])


@app.get("/api/admin/clients")
@authentification_requise
def admin_clients():
    """Liste complète des clients, réservée aux administrateurs."""
    if g.utilisateur.get("role") != "admin":
        return jsonify(erreur="Accès réservé aux administrateurs"), 403
    with connexion_base() as base:
        lignes = base.execute(
            "SELECT id, nom, adresse, ville, telephone, courriel FROM clients ORDER BY id"
        ).fetchall()
    return jsonify(
        clients=[
            {
                "id": l[0],
                "nom": l[1],
                "adresse": l[2],
                "ville": l[3],
                "telephone": l[4],
                "courriel": l[5],
            }
            for l in lignes
        ]
    )
