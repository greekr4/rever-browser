/**
 * 내 정보 관리와 회원 탈퇴
 * 2013.04.02  전산정보과  최초 작성
 * 2019.06.25  전산정보과  문자 알림 추가
 */

/* 저장 */
function fn_save() {
	var frm = document.infoForm;
	if (!/^01\d-\d{3,4}-\d{4}$/.test(frm.mbtlnum.value)) {
		alert("휴대전화 번호를 010-0000-0000 형식으로 입력해 주십시오.");
		frm.mbtlnum.focus();
		return;
	}
	fn_ajax("/mypage/updateMyInfo.do", $(frm).serialize(), function (data) {
		alert(data.resultMsg);
	});
}

function fn_withdraw() {
	var frm = document.infoForm;
	if (fn_isEmpty(frm.userPw.value)) {
		alert("비밀번호를 입력해 주십시오.");
		frm.userPw.focus();
		return;
	}
	if (!frm.agreeYn.checked) {
		alert("탈퇴에 동의해 주십시오.");
		frm.agreeYn.focus();
		return;
	}
	if (!confirm("정말 탈퇴하시겠습니까? 되돌릴 수 없습니다.")) {
		return;
	}
	fn_ajax("/mypage/deleteMember.do", $(frm).serialize(), function (data) {
		alert(data.resultMsg);
		if (data.resultCode === "SUCCESS") {
			location.href = "/main.do";
		}
	});
}
