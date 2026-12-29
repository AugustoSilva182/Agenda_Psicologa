"""Testes da Área do Cliente: login isolado, RBAC, CSRF e agendamento."""

from __future__ import annotations

from datetime import timedelta

from app.models import Agendamento, Bloqueio, db
from tests.base import BaseAppTestCase


class TestClientePortal(BaseAppTestCase):
    """Valida a página exclusiva do cliente e seu isolamento administrativo."""

    def _login_cliente(
        self,
        email: str,
        senha: str,
        next_url: str | None = None,
        follow_redirects: bool = False,
    ):
        csrf_token = self.obter_csrf_token("/cliente/login")
        payload = {
            "csrf_token": csrf_token,
            "email": email,
            "senha": senha,
        }
        if next_url is not None:
            payload["next"] = next_url
        return self.client.post(
            "/cliente/login", data=payload, follow_redirects=follow_redirects
        )

    def test_cliente_redireciona_para_login_quando_nao_autenticado(self) -> None:
        resp = self.client.get("/cliente", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/cliente/login", resp.headers["Location"])

    def test_cliente_login_usuario_teste_e_agendamento_via_data_hora_e_slot(self) -> None:
        cliente = self.criar_paciente(
            nome="Cliente Teste",
            email="teste",
            telefone="(11) 98888-0000",
            senha="teste",
        )

        resp_login = self._login_cliente("teste", "teste", follow_redirects=False)
        self.assertEqual(resp_login.status_code, 302)
        self.assertIn("/cliente", resp_login.headers["Location"])

        resp_portal = self.client.get("/cliente", follow_redirects=False)
        self.assertEqual(resp_portal.status_code, 200)
        html = resp_portal.get_data(as_text=True)
        self.assertIn("Michele Porfirio", html)
        self.assertNotIn('href="/painel"', html)

        # Agendamento 1: formulário direto (data + hora separados)
        slot1 = self.proximo_slot_util(hora=10)
        csrf_token = self.obter_csrf_token("/cliente")
        resp_ag1 = self.client.post(
            "/cliente/agendar",
            data={
                "csrf_token": csrf_token,
                "data": slot1.date().isoformat(),
                "hora": slot1.strftime("%H:%M"),
                "observacoes": "Consulta via formulário data e hora",
                "visao": "semana",
                "data_retorno": slot1.date().isoformat(),
            },
            follow_redirects=False,
        )
        self.assertEqual(resp_ag1.status_code, 302)
        ag1 = Agendamento.query.filter_by(
            usuario_id=cliente.id, data_hora=slot1, status="confirmado"
        ).first()
        self.assertIsNotNone(ag1)

        # Agendamento 2: modal da grade (data_hora ISO)
        slot2 = self.proximo_slot_util(hora=14)
        csrf_token = self.obter_csrf_token("/cliente")
        resp_ag2 = self.client.post(
            "/cliente/agendar",
            data={
                "csrf_token": csrf_token,
                "data_hora": slot2.strftime("%Y-%m-%dT%H:%M"),
                "observacoes": "Consulta via grade semanal",
                "visao": "semana",
                "data_retorno": slot2.date().isoformat(),
            },
            follow_redirects=False,
        )
        self.assertEqual(resp_ag2.status_code, 302)
        ag2 = Agendamento.query.filter_by(
            usuario_id=cliente.id, data_hora=slot2, status="confirmado"
        ).first()
        self.assertIsNotNone(ag2)
        assert ag2 is not None

        # Cancelamento próprio pela Área do Cliente
        csrf_token = self.obter_csrf_token("/cliente")
        resp_canc = self.client.post(
            f"/cliente/agendamentos/{ag2.id}/cancelar",
            data={"csrf_token": csrf_token},
            follow_redirects=False,
        )
        self.assertEqual(resp_canc.status_code, 302)
        db.session.refresh(ag2)
        self.assertEqual(ag2.status, "cancelado")

    def test_cliente_nao_possui_permissoes_admin(self) -> None:
        self.criar_paciente(
            nome="Cliente Teste",
            email="teste",
            telefone="(11) 98888-0000",
            senha="teste",
        )
        outro = self.criar_paciente(
            nome="Outro Paciente",
            email="outro.cliente@exemplo.test",
            telefone="(11) 97777-6666",
        )
        slot_outro = self.proximo_slot_util(hora=15)
        ag_outro = Agendamento(
            usuario_id=outro.id, data_hora=slot_outro, status="confirmado"
        )
        bloqueio = Bloqueio(
            data=self.proximo_dia_util(min_dias=10), motivo="Recesso"
        )
        db.session.add_all([ag_outro, bloqueio])
        db.session.commit()
        ag_outro_id = ag_outro.id
        bloqueio_id = bloqueio.id

        self._login_cliente("teste", "teste")

        self.assertEqual(self.client.get("/painel", follow_redirects=False).status_code, 403)

        csrf_token = self.obter_csrf_token("/cliente")
        resp_add = self.client.post(
            "/painel/bloqueios",
            data={
                "csrf_token": csrf_token,
                "data": (slot_outro.date() + timedelta(days=3)).isoformat(),
                "motivo": "Bloqueio indevido",
            },
            follow_redirects=False,
        )
        self.assertEqual(resp_add.status_code, 403)

        resp_rem = self.client.post(
            f"/painel/bloqueios/{bloqueio_id}/remover",
            data={"csrf_token": csrf_token},
            follow_redirects=False,
        )
        self.assertEqual(resp_rem.status_code, 403)
        self.assertIsNotNone(db.session.get(Bloqueio, bloqueio_id))

        # Cliente não pode cancelar consulta de outro paciente
        resp_canc_outro = self.client.post(
            f"/cliente/agendamentos/{ag_outro_id}/cancelar",
            data={"csrf_token": csrf_token},
            follow_redirects=False,
        )
        self.assertEqual(resp_canc_outro.status_code, 403)
        db.session.refresh(ag_outro)
        self.assertEqual(ag_outro.status, "confirmado")

    def test_admin_bloqueado_no_login_do_cliente_e_autentica_no_login_padrao(self) -> None:
        admin = self.criar_profissional(
            nome="Michele Porfirio",
            email="admin",
            telefone="(11) 99999-0000",
        )

        # Admin não entra pela página de login do cliente
        resp_bloqueado = self._login_cliente(
            admin.email, self.SENHA_PADRAO, follow_redirects=False
        )
        self.assertEqual(resp_bloqueado.status_code, 403)
        with self.client.session_transaction() as sess:
            self.assertIsNone(sess.get("user_id"))

        # Admin autentica normalmente em /login e vai para /painel
        resp_login_admin = self.login("admin", senha=self.SENHA_PADRAO, follow_redirects=False)
        self.assertEqual(resp_login_admin.status_code, 302)
        self.assertIn("/painel", resp_login_admin.headers["Location"])

        # Admin autenticado visitando GET /cliente é redirecionado para /painel
        resp_get_cliente = self.client.get("/cliente", follow_redirects=False)
        self.assertEqual(resp_get_cliente.status_code, 302)
        self.assertIn("/painel", resp_get_cliente.headers["Location"])

        # Admin autenticado tentando POST /cliente/agendar recebe 403
        slot = self.proximo_slot_util(hora=11)
        csrf_token = self.obter_csrf_token("/painel")
        resp_post_cliente = self.client.post(
            "/cliente/agendar",
            data={
                "csrf_token": csrf_token,
                "data": slot.date().isoformat(),
                "hora": "11:00",
            },
            follow_redirects=False,
        )
        self.assertEqual(resp_post_cliente.status_code, 403)

    def test_cliente_post_sem_csrf_retorna_403(self) -> None:
        self.criar_paciente(email="teste", senha="teste")
        resp_login = self.client.post(
            "/cliente/login",
            data={"email": "teste", "senha": "teste"},
            follow_redirects=False,
        )
        self.assertEqual(resp_login.status_code, 403)

        self._login_cliente("teste", "teste")
        slot = self.proximo_slot_util(hora=10)
        resp_agendar = self.client.post(
            "/cliente/agendar",
            data={"data": slot.date().isoformat(), "hora": "10:00"},
            follow_redirects=False,
        )
        self.assertEqual(resp_agendar.status_code, 403)
