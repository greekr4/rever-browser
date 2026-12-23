/**
 * 로그인
 * 2013.04.02  전산정보과  최초 작성
 * 2015.10.19  전산정보과  아이디 저장 추가
 */

function fn_login() {
	var frm = document.loginForm;
	if (fn_isEmpty(frm.userId.value)) {
		alert("아이디를 입력해 주십시오.");
		frm.userId.focus();
		return;
	}
	if (fn_isEmpty(frm.userPw.value)) {
		alert("비밀번호를 입력해 주십시오.");
		frm.userPw.focus();
		return;
	}
	if ($("#saveId").prop("checked")) {
		localStorage.setItem("saveId", frm.userId.value);
	} else {
		localStorage.removeItem("saveId");
	}
	frm.action = "/login/loginProc.do";
	frm.submit();
}

$(function () {
	var saveId = localStorage.getItem("saveId");
	if (saveId) {
		$("#userId").val(saveId);
		$("#saveId").prop("checked", true);
		$("#userPw").focus();
	} else {
		$("#userId").focus();
	}
});
