/**
 * 증명서 발급
 * 2014.08.27  전산정보과  최초 작성
 * 2017.05.12  전산정보과  화면 키패드 적용
 */

var CERT_URL = "/cert/";

function fn_clearPin() {
	$("#pinView").val("");
	document.certForm.encPin.value = "";
}

/* 발급 신청 */
function fn_issue() {
	var frm = document.certForm;
	if (!frm.certSe.value) {
		alert("발급할 증명서를 선택해 주십시오.");
		return;
	}
	if (frm.useSe.value === "") {
		alert("사용 용도를 선택해 주십시오.");
		frm.useSe.focus();
		return;
	}
	if (frm.encPin.value === "") {
		alert("발급 PIN을 입력해 주십시오.");
		fn_openKeypad();
		return;
	}
	fn_ajax(CERT_URL + "issueCert.do", $(frm).serialize(), function (data) {
		fn_clearPin();
		if (data.resultCode !== "SUCCESS") {
			alert(data.resultMsg);
			return;
		}
		alert(data.fee > 0
			? "발급 신청을 접수했습니다. 발급 내역에서 수수료를 납부해 주십시오."
			: "증명서를 발급했습니다. 발급 내역에서 출력해 주십시오.");
		location.reload();
	});
}

/* 수수료 납부 */
function fn_openPay(issueNo, certNm, fee) {
	document.payForm.issueNo.value = issueNo;
	$("#payCert").text(certNm);
	$("#payAmt").text(fn_comma(fee));
	fn_openLayer("layerPay");
}

function fn_pay() {
	if (!confirm("수수료를 납부하시겠습니까?")) {
		return;
	}
	fn_ajax(CERT_URL + "payFee.do", $(document.payForm).serialize(), function (data) {
		alert(data.resultMsg);
		location.reload();
	});
}

/* 증명서 출력 창 */
function fn_print(issueNo) {
	fn_popup(CERT_URL + "certView.do?issueNo=" + issueNo, "certView", 760, 860);
}
