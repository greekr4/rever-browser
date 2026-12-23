/**
 * 고시 공고
 * 2015.10.19  전산정보과  최초 작성
 */

function fn_gosiList(pageNo) {
	document.gosiForm.pageIndex.value = pageNo;
	fn_ajax("/bbs/gosiListAjax.do", $(document.gosiForm).serialize(), function (html) {
		$("#gosiArea").html(html);
	}, "html");
}

$(function () {
	fn_gosiList(1);
});
