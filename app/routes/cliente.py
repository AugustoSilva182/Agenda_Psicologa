"""Rotas exclusivas da Área do Cliente (login isolado e agendamento sem permissões admin)."""

from __future__ import annotations

from datetime import date, datetime, timedelta

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.models import Agendamento, Usuario
from app.routes.auth import _get_dummy_hash
from app.security import (
    cliente_required,
    get_current_user,
    is_safe_redirect_url,
    log_audit,
    mascarar_email,
    rate_limit,
    verify_password,
)
from app.services.schedule import (
    AgendamentoErro,
    agora_local,
    cancelar_agendamento,
    criar_agendamento,
    gerar_horarios_do_dia,
    obter_agenda_dia,
    obter_agenda_semana,
)

cliente_bp = Blueprint("cliente", __name__, url_prefix="/cliente")


def _parse_data_param(valor: str | None) -> date:
    """Converte parâmetro de data YYYY-MM-DD com fallback seguro para hoje."""
    if not valor:
        return date.today()
    try:
        return date.fromisoformat(valor.strip())
    except ValueError:
        return date.today()


def _safe_cliente_next(destino: str | None) -> str:
    """Garante destino interno seguro e fora da área administrativa."""
    if not is_safe_redirect_url(destino):
        return ""
    alvo = (destino or "").strip()
    if alvo.startswith("/painel"):
        return ""
    return alvo


@cliente_bp.get("/login")
def login() -> Response | str:
    """Exibe a página de acesso exclusiva do cliente."""
    usuario = get_current_user()
    if usuario is not None:
        if usuario.is_profissional:
            flash(
                "Você está conectado como administrador. A área do cliente é exclusiva para pacientes.",
                "info",
            )
            return redirect(url_for("admin.painel"))
        return redirect(url_for("cliente.portal"))

    next_url = _safe_cliente_next(request.args.get("next", ""))
    return render_template("cliente/login.html", next_url=next_url)


@cliente_bp.post("/login")
@rate_limit(limit=10, window_seconds=60, key_prefix="cliente_login")
def login_post() -> Response | str:
    """Autentica exclusivamente usuários com perfil `paciente`."""
    next_url = _safe_cliente_next(
        request.form.get("next") or request.args.get("next") or ""
    )

    email_raw = (
        request.form.get("email") or request.form.get("usuario") or ""
    ).strip().lower()
    senha = request.form.get("senha", "")

    if not email_raw or not senha:
        flash("Informe seu usuário/e-mail e sua senha.", "erro")
        return (
            render_template(
                "cliente/login.html", email=email_raw, next_url=next_url
            ),
            400,
        )

    usuario = Usuario.query.filter_by(email=email_raw).first()
    rounds = int(current_app.config.get("BCRYPT_ROUNDS", 12))
    if usuario is None or not usuario.ativo:
        verify_password(senha, _get_dummy_hash(rounds))
        credenciais_validas = False
    else:
        credenciais_validas = verify_password(senha, usuario.senha_hash)

    if not credenciais_validas or usuario is None:
        log_audit("cliente_login_falha", detalhes=f"email={mascarar_email(email_raw)}")
        flash("Usuário/e-mail ou senha inválidos.", "erro")
        return (
            render_template(
                "cliente/login.html", email=email_raw, next_url=next_url
            ),
            401,
        )

    if usuario.is_profissional:
        log_audit(
            "cliente_login_bloqueado_admin",
            usuario_id=usuario.id,
            detalhes="Tentativa de login admin na página do cliente.",
        )
        flash(
            "Esta página é exclusiva para clientes. Administradores devem entrar pelo acesso administrativo.",
            "erro",
        )
        return (
            render_template(
                "cliente/login.html", email=email_raw, next_url=next_url
            ),
            403,
        )

    session.clear()
    session.permanent = True
    session["user_id"] = usuario.id
    log_audit("cliente_login_sucesso", usuario_id=usuario.id)

    flash(f"Bem-vindo(a), {usuario.nome.split()[0]}!", "sucesso")
    if next_url:
        return redirect(next_url)
    return redirect(url_for("cliente.portal"))


@cliente_bp.get("")
@cliente_bp.get("/")
@cliente_required
def portal() -> str:
    """Exibe a Área do Cliente para marcar dia e hora da consulta."""
    usuario = get_current_user()
    assert usuario is not None

    visao = request.args.get("visao", "semana").strip().lower()
    if visao not in {"semana", "dia"}:
        visao = "semana"

    data_ref = _parse_data_param(request.args.get("data"))

    if visao == "dia":
        dias = [obter_agenda_dia(data_ref)]
        data_anterior = (data_ref - timedelta(days=1)).isoformat()
        data_proxima = (data_ref + timedelta(days=1)).isoformat()
        titulo_periodo = data_ref.strftime("%d/%m/%Y")
    else:
        segunda = data_ref - timedelta(days=data_ref.weekday())
        domingo = segunda + timedelta(days=6)
        dias = obter_agenda_semana(segunda)
        data_anterior = (segunda - timedelta(days=7)).isoformat()
        data_proxima = (segunda + timedelta(days=7)).isoformat()
        titulo_periodo = (
            f"{segunda.strftime('%d/%m/%Y')} a {domingo.strftime('%d/%m/%Y')}"
        )

    horarios_disponiveis = [h.strftime("%H:%M") for h in gerar_horarios_do_dia()]

    meus_agendamentos = (
        Agendamento.query.filter(
            Agendamento.usuario_id == usuario.id,
            Agendamento.data_hora >= agora_local(),
        )
        .order_by(Agendamento.data_hora.asc())
        .all()
    )

    return render_template(
        "cliente/portal.html",
        visao=visao,
        data_ref=data_ref.isoformat(),
        data_hoje=date.today().isoformat(),
        data_anterior=data_anterior,
        data_proxima=data_proxima,
        titulo_periodo=titulo_periodo,
        dias=dias,
        horarios_disponiveis=horarios_disponiveis,
        meus_agendamentos=meus_agendamentos,
    )


@cliente_bp.post("/agendar")
@cliente_required
@rate_limit(limit=20, window_seconds=60, key_prefix="cliente_agendar")
def agendar() -> Response:
    """Confirma um agendamento enviado pelo formulário direto ou pela grade."""
    usuario = get_current_user()
    assert usuario is not None

    observacoes = request.form.get("observacoes", "")
    visao = request.form.get("visao", "semana").strip().lower()
    if visao not in {"semana", "dia"}:
        visao = "semana"
    data_retorno = request.form.get("data_retorno", "").strip()

    data_hora_raw = request.form.get("data_hora", "").strip()
    data_raw = request.form.get("data", "").strip()
    hora_raw = request.form.get("hora", "").strip()

    try:
        if data_hora_raw:
            dt_agendamento = datetime.strptime(data_hora_raw, "%Y-%m-%dT%H:%M")
        elif data_raw and hora_raw:
            dt_agendamento = datetime.strptime(
                f"{data_raw}T{hora_raw}", "%Y-%m-%dT%H:%M"
            )
        else:
            raise ValueError("Data e hora ausentes.")
    except ValueError:
        flash("Data ou horário inválidos. Selecione um dia e horário válidos.", "erro")
        return redirect(
            url_for("cliente.portal", data=data_retorno or data_raw or None, visao=visao)
        )

    try:
        novo, relatorio = criar_agendamento(
            usuario=usuario,
            data_hora=dt_agendamento,
            observacoes=observacoes,
        )
        data_fmt = novo.data_hora.strftime("%d/%m/%Y às %H:%M")
        if relatorio.get("modo") == "async":
            msg = (
                f"Consulta confirmada para {data_fmt}! "
                "As confirmações por e-mail e WhatsApp estão sendo enviadas."
            )
        else:
            ok_total = all(
                isinstance(item, dict) and item.get("ok")
                for item in relatorio.values()
            )
            if ok_total:
                msg = (
                    f"Consulta confirmada para {data_fmt}! "
                    "Notificações enviadas por e-mail e WhatsApp."
                )
            else:
                msg = (
                    f"Consulta confirmada para {data_fmt}! "
                    "Alguns canais de notificação estão pendentes de configuração."
                )
        flash(msg, "sucesso")
    except AgendamentoErro as exc:
        flash(str(exc), "erro")

    return redirect(
        url_for(
            "cliente.portal",
            data=data_retorno or dt_agendamento.date().isoformat(),
            visao=visao,
        )
    )


@cliente_bp.post("/agendamentos/<int:agendamento_id>/cancelar")
@cliente_required
def cancelar(agendamento_id: int) -> Response:
    """Cancela um agendamento pertencente ao próprio cliente autenticado."""
    usuario = get_current_user()
    assert usuario is not None

    try:
        agendamento = cancelar_agendamento(agendamento_id, usuario)
        flash(
            f"Agendamento de {agendamento.data_hora.strftime('%d/%m/%Y às %H:%M')} cancelado.",
            "info",
        )
    except LookupError:
        abort(404, description="Agendamento não encontrado.")
    except PermissionError:
        abort(403, description="Você não tem permissão para cancelar este agendamento.")
    except AgendamentoErro as exc:
        flash(str(exc), "erro")

    return redirect(url_for("cliente.portal"))
